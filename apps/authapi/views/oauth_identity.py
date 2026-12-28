"""OAuth identity token checks and login user resolution."""

from django.http import HttpResponseRedirect

from allauth.socialaccount.models import SocialAccount
from rest_framework import status
from rest_framework.response import Response

from apps.authapi.signin_error import request_wants_html
from apps.companies.access import (
    ERROR_INVITATION_REVOKED,
    MSG_INVITATION_REVOKED,
    is_login_blocked_by_revoked_invitation,
)
from apps.companies.models import Company

from ..login_audit import (
    LoginOutcome,
    record_login_event,
)
from ..oauth import (
    OAuthTokenBundle,
    get_social_app_for_client,
    resolve_oauth_client,
)
from ..oauth_errors import ShelluiOAuthError
from ..oauth_user import (
    OAuthProfile,
    extract_oauth_profile,
    resolve_oauth_user,
)

from .common import User
from .oauth_http import _shellui_oauth_bounce_or_json


def _oauth_id_token_invalid_response(
    *,
    request,
    provider: str,
    company: Company,
    client_tz: str = '',
    client_dev: str | None = None,
    redirect_to_raw: str | None = None,
) -> Response:
    detail = 'OAuth identity token could not be verified.'
    record_login_event(
        request=request,
        outcome=LoginOutcome.FAILURE,
        provider=provider,
        user=None,
        company=company,
        failure_reason='oauth_id_token_invalid',
        client_timezone=client_tz,
        client_device_id=client_dev,
    )
    bounced = _shellui_oauth_bounce_or_json(
        request,
        message=detail,
        error_code='oauth_id_token_invalid',
        redirect_to_raw=redirect_to_raw,
        company=company,
    )
    if isinstance(bounced, HttpResponseRedirect) or request_wants_html(request):
        return bounced
    return Response({'detail': detail, 'error_code': 'oauth_id_token_invalid'}, status=status.HTTP_400_BAD_REQUEST)


def _oauth_provider_error_response(
    *,
    request,
    exc: ShelluiOAuthError,
    provider: str,
    company: Company,
    client_tz: str = '',
    client_dev: str | None = None,
    redirect_to_raw: str | None = None,
):
    record_login_event(
        request=request,
        outcome=LoginOutcome.FAILURE,
        provider=provider,
        user=None,
        company=company,
        failure_reason=exc.code,
        client_timezone=client_tz,
        client_device_id=client_dev,
    )
    return _shellui_oauth_bounce_or_json(
        request,
        message=exc.message,
        status_code=exc.status_code,
        error_code=exc.code,
        redirect_to_raw=redirect_to_raw,
        company=company,
    )

_SUBJECT_BOUND_ALLAUTH_IDS = frozenset({'openid_connect', 'okta', 'auth0', 'google'})


def _openid_connect_scope_includes_openid(social_app) -> bool:
    """True when the OpenID Connect app's effective scope includes ``openid``."""
    from allauth.socialaccount.providers import registry
    from django.http import HttpRequest

    request = HttpRequest()
    provider = registry.get_class('openid_connect')(request, app=social_app)
    scope = provider.get_scope()
    return any(str(part).strip() == 'openid' for part in scope)


def _missing_id_token_is_fatal(entry, social_app) -> bool:
    """Okta and Auth0 always require an id_token. OIDC does when scope includes openid."""
    if entry is None:
        return False
    if entry.allauth_id in {'okta', 'auth0'}:
        return True
    if entry.allauth_id != 'openid_connect':
        return False
    return _openid_connect_scope_includes_openid(social_app)


def _login_id_token_claims(
    *,
    provider: str,
    token_bundle: OAuthTokenBundle,
    company_id: int,
    company_oauth_client_id: int | None,
) -> dict | None:
    """Claims from one Shellui verification. None means the login must be rejected.

    A missing id_token raises ``oauth_id_token_missing`` for Okta, Auth0, and for
    OpenID Connect apps whose scope includes ``openid``. Other providers keep the
    previous allow-empty behavior.
    """
    resolved = resolve_oauth_client(
        provider,
        company_id=company_id,
        company_oauth_client_id=company_oauth_client_id,
    )
    from apps.authapi.oauth_errors import OAuthIdTokenError
    from apps.authapi.oauth_id_token import verified_login_id_token_claims
    from apps.authapi.oauth_idp_policy import requires_verified_id_token_for_login

    entry = resolved.catalog_entry
    raw = (token_bundle.id_token or '').strip()
    social_app = get_social_app_for_client(resolved)
    if not raw:
        if _missing_id_token_is_fatal(entry, social_app):
            raise OAuthIdTokenError(
                'The identity provider did not return an id_token.',
                code='oauth_id_token_missing',
            )
        return {}
    if not requires_verified_id_token_for_login(entry):
        return {}
    claims = verified_login_id_token_claims(
        entry=entry,
        social_app=social_app,
        id_token_raw=raw,
        userinfo={},
    )
    return claims or None


def _oauth_subject_mismatch(entry, userinfo: dict, id_claims: dict) -> bool:
    if entry is None or entry.allauth_id not in _SUBJECT_BOUND_ALLAUTH_IDS or not id_claims:
        return False
    claim_sub = id_claims.get('sub')
    if not isinstance(claim_sub, str) or not claim_sub.strip():
        return False
    info_sub = userinfo.get('sub') if isinstance(userinfo, dict) else None
    if not isinstance(info_sub, str) or not info_sub.strip():
        return True
    return info_sub.strip() != claim_sub.strip()


def _resolve_oauth_login_user(
    *,
    provider: str,
    company: Company,
    userinfo: dict,
    token_bundle: OAuthTokenBundle,
    company_oauth_client_id: int | None,
    id_token_claims: dict | None = None,
) -> tuple[User | None, bool, OAuthProfile | None, str | None, str | None]:
    resolved = resolve_oauth_client(
        provider,
        company_id=company.id,
        company_oauth_client_id=company_oauth_client_id,
    )
    social_app = get_social_app_for_client(resolved)
    from apps.authapi.oauth_id_token import verified_login_id_token_claims
    from apps.authapi.oauth_idp_policy import requires_verified_id_token_for_login

    if id_token_claims is None:
        id_claims = verified_login_id_token_claims(
            entry=resolved.catalog_entry,
            social_app=social_app,
            id_token_raw=token_bundle.id_token,
            userinfo=userinfo,
        )
        if (
            token_bundle.id_token
            and requires_verified_id_token_for_login(resolved.catalog_entry)
            and not id_claims
        ):
            return None, False, None, 'OAuth identity token could not be verified.', 'oauth_id_token_invalid'
    else:
        id_claims = id_token_claims
    if _oauth_subject_mismatch(resolved.catalog_entry, userinfo, id_claims):
        return (
            None,
            False,
            None,
            'OAuth userinfo subject does not match the identity token.',
            'oauth_subject_mismatch',
        )
    profile, perror = extract_oauth_profile(
        provider,
        userinfo,
        token_bundle.access_token,
        tenant=resolved.tenant,
        id_token_claims=id_claims,
        catalog_entry=resolved.catalog_entry,
        social_app=social_app,
    )
    if perror or profile is None:
        return None, False, None, perror or 'Invalid provider profile.', 'oauth_identity_failed'
    if is_login_blocked_by_revoked_invitation(company, profile.email):
        return None, False, profile, MSG_INVITATION_REVOKED, ERROR_INVITATION_REVOKED
    user, created, uerror, uerror_code = resolve_oauth_user(
        provider=provider,
        profile=profile,
        catalog_entry=resolved.catalog_entry,
    )
    if uerror or user is None:
        return None, False, profile, uerror, uerror_code
    return user, created, profile, None, None


def _link_social_account(user: User, profile: OAuthProfile, userinfo: dict) -> None:
    SocialAccount.objects.update_or_create(
        provider=profile.social_provider,
        uid=profile.social_uid,
        defaults={
            'user': user,
            'extra_data': userinfo if isinstance(userinfo, dict) else {},
        },
    )
    if profile.email_verified_for_link:
        from apps.federation.session import remember_verified_email

        remember_verified_email(user, profile.email)
