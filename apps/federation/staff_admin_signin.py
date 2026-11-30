"""Django admin sign-in for Shellui services: staff email, password and authenticator code.

Serves OpenID clients marked ``shellui_staff_admin``. Every sign-in asks for the password
and a fresh code. The provider cookie is not read or set. Accounts that are not staff, or
have no confirmed authenticator, get no code. The code carries ``amr`` for the id_token.
"""

from __future__ import annotations

from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.hashers import check_password
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render

from apps.agents.mcp_signin import page_language, protect_page
from apps.authapi.login_audit import LoginOutcome, record_login_event
from apps.authapi.staff_admin_login import (
    clear_staff_login_failures,
    consume_totp_code,
    record_staff_login_failure,
    staff_account_locked,
    staff_totp_confirmed,
)
from apps.federation.provider import AuthorizeSpec, _redirect_error, issue_authorization_redirect

PROVIDER = 'shellui_admin_sso'
ADMIN_AMR = ['pwd', 'otp']

# Not a real password hash. Makes the failure path do similar work.
_DUMMY_PASSWORD_HASH = 'pbkdf2_sha256$600000$oidsalt$invalidinvalidinvalidinvalidinvalidinvalidinvalid='

_COPY = {
    'en': {
        'title': 'Sign in to admin with Shellui',
        'lead': 'Staff accounts only. Enter your email, password and authenticator code.',
        'email': 'Email',
        'password': 'Password',
        'otp': 'Authenticator code',
        'submit': 'Sign in',
        'cancel': 'Cancel',
        'failed': 'The email, password or code is wrong.',
        'locked': 'This account is temporarily locked.',
        'not_staff': 'This account is not staff.',
        'no_totp': 'This staff account has no authenticator. Enroll one with enroll_staff_totp.',
    },
    'fr': {
        'title': "Connexion à l'administration avec Shellui",
        'lead': "Comptes staff uniquement. Saisissez votre e-mail, votre mot de passe et le code de l'authentificateur.",
        'email': 'E-mail',
        'password': 'Mot de passe',
        'otp': "Code de l'authentificateur",
        'submit': 'Se connecter',
        'cancel': 'Annuler',
        'failed': "L'e-mail, le mot de passe ou le code est incorrect.",
        'locked': 'Ce compte est temporairement verrouillé.',
        'not_staff': "Ce compte n'est pas staff.",
        'no_totp': "Ce compte staff n'a pas d'authentificateur. Ajoutez-en un avec enroll_staff_totp.",
    },
}


def _copy(request) -> dict[str, str]:
    return _COPY.get(page_language(request)) or _COPY['en']


def render_staff_admin_page(request: HttpRequest, spec: AuthorizeSpec, *, error: str = '', status: int = 200):
    response = render(
        request,
        'federation/staff_admin_signin.html',
        {
            'page_language': page_language(request),
            'copy': _copy(request),
            'error': error,
            'cancel_url': _redirect_error(spec.redirect_uri, 'access_denied', spec.state)['Location'],
        },
        status=status,
    )
    return protect_page(response)


def _is_staff(user) -> bool:
    return bool(user.is_staff or user.is_superuser)


def staff_admin_post(request: HttpRequest, spec: AuthorizeSpec) -> HttpResponse:
    copy = _copy(request)
    email = str(request.POST.get('email') or '').strip()
    password = str(request.POST.get('password') or '')
    otp = str(request.POST.get('otp') or '')
    User = get_user_model()
    account = None
    if email and '@' in email and len(email) <= 254 and password and len(password) <= 256:
        account = User.objects.filter(email__iexact=email, is_active=True).order_by('id').first()
    if account is None or not account.has_usable_password():
        check_password(password or 'x', _DUMMY_PASSWORD_HASH)
        return render_staff_admin_page(request, spec, error=copy['failed'], status=400)
    if staff_account_locked(account):
        return render_staff_admin_page(request, spec, error=copy['locked'], status=403)
    authed = authenticate(request, username=account.get_username(), password=password)
    if authed is None:
        record_staff_login_failure(account)
        return _failed(request, spec, account, copy['failed'], status=400)
    if not _is_staff(authed):
        return _failed(request, spec, authed, copy['not_staff'], status=403)
    if not staff_totp_confirmed(authed):
        record_staff_login_failure(authed)
        return _failed(request, spec, authed, copy['no_totp'], status=403)
    if not consume_totp_code(authed, otp):
        record_staff_login_failure(authed)
        return _failed(request, spec, authed, copy['failed'], status=400)
    clear_staff_login_failures(authed)
    record_login_event(request=request, outcome=LoginOutcome.SUCCESS, provider=PROVIDER, user=authed)
    return issue_authorization_redirect(spec, authed, '', amr=ADMIN_AMR)


def _failed(request, spec, user, error: str, *, status: int) -> HttpResponse:
    record_login_event(
        request=request,
        outcome=LoginOutcome.FAILURE,
        provider=PROVIDER,
        user=user,
        failure_reason=error,
    )
    return render_staff_admin_page(request, spec, error=error, status=status)
