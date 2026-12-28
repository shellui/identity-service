"""OAuth authorize URLs, confirm pages, and login completion."""

from urllib.parse import urlencode

from django.http import HttpResponse
from django.shortcuts import render
from django.urls import reverse

from apps.companies.models import Company
from apps.companies.redirect_allowlist import append_oauth_error_params

from .. import metrics as auth_metrics
from ..desktop_return import (
    client_redirect_reports_success,
    client_redirect_response,
)
from ..login_audit import (
    LoginOutcome,
    record_login_event,
)
from ..oauth_confirm import build_oauth_confirm_token
from ..oauth_page_copy import oauth_page_copy
from ..oauth_session_code import (
    build_code_redirect_url,
    create_oauth_session_delivery_code,
)

from .common import User
from .tokens import (
    _issue_shellui_tokens,
    _resolve_token_delivery,
)
from .user_helpers import (
    _notify_user_logged_in_for_oauth,
    _user_display_initials,
)
from .oauth_client_lookup import _enabled_oauth_providers


def _build_callback_redirect(redirect_to: str, payload: dict, provider: str) -> str:
    params = {
        'access_token': payload['access_token'],
        'refresh_token': payload['refresh_token'],
        'token_type': payload['token_type'],
        'expires_at': str(payload['expires_at']),
        'expires_in': str(payload['expires_in']),
        'provider': provider,
    }
    return f"{redirect_to}#{urlencode(params)}"


def _build_oauth_login_redirect(
    *,
    user: User,
    company: Company,
    redirect_to: str,
    payload: dict,
    provider: str,
    token_delivery: str,
    code_challenge: str | None = None,
) -> str:
    challenge = (code_challenge or '').strip()
    # Tokens are never put in the URL fragment. ``token_delivery=fragment`` and
    # ``OAUTH_TOKEN_DELIVERY=fragment`` fall back to the one-time code, which
    # needs PKCE. Otherwise fragment delivery would skip the PKCE check (#99).
    del token_delivery
    # http(s) code delivery is bound the same way. Do not issue a code that
    # can be redeemed with only the query string.
    if not challenge:
        return append_oauth_error_params(
            redirect_to,
            'code_challenge is required for this redirect.',
            'pkce_required',
        )
    delivery = create_oauth_session_delivery_code(
        user=user,
        company=company,
        redirect_to=redirect_to,
        token_payload={**payload, 'provider': provider},
        code_challenge=challenge,
    )
    return build_code_redirect_url(redirect_to, delivery.code)


def _provider_display_label(provider: str) -> str:
    labels = {'github': 'GitHub', 'google': 'Google', 'microsoft': 'Microsoft'}
    key = str(provider or '').strip().lower()
    return labels.get(key, key.title() or 'OAuth')


def _build_shellui_authorize_url(
    request,
    *,
    company: Company,
    redirect_to: str,
    provider: str,
    company_oauth_client_id: int | None = None,
    client_timezone: str | None = None,
    client_device_id: str | None = None,
    switch_account: bool = False,
    code_challenge: str | None = None,
) -> str:
    params: dict[str, str] = {
        'provider': str(provider).strip().lower(),
        'company_id': str(company.id),
        'redirect_to': redirect_to,
    }
    challenge = (code_challenge or '').strip()
    if challenge:
        params['code_challenge'] = challenge
        params['code_challenge_method'] = 'S256'
    if company_oauth_client_id is not None:
        params['company_oauth_client_id'] = str(company_oauth_client_id)
    tz = (client_timezone or '').strip()
    if tz:
        params['client_timezone'] = tz[:64]
    dev = (client_device_id or '').strip()
    if dev:
        params['client_device_id'] = dev[:128]
    if switch_account:
        params['switch_account'] = '1'
    path = f"{reverse('shellui-authorize')}?{urlencode(params)}"
    return request.build_absolute_uri(path)


def _oauth_method_choices_for_company(
    request,
    company: Company,
    redirect_to: str,
    *,
    current_provider: str | None = None,
    client_timezone: str | None = None,
    client_device_id: str | None = None,
    switch_account: bool = False,
    code_challenge: str | None = None,
) -> list[dict]:
    current = str(current_provider or '').strip().lower()
    choices: list[dict] = []
    for provider in _enabled_oauth_providers(company):
        choices.append(
            {
                'provider': provider,
                'label': _provider_display_label(provider),
                'url': _build_shellui_authorize_url(
                    request,
                    company=company,
                    redirect_to=redirect_to,
                    provider=provider,
                    client_timezone=client_timezone,
                    client_device_id=client_device_id,
                    switch_account=switch_account and provider == current,
                    code_challenge=code_challenge,
                ),
                'current': provider == current,
            }
        )
    return choices


def _render_oauth_method_select_page(
    request,
    *,
    company: Company,
    redirect_to: str,
    client_timezone: str | None = None,
    client_device_id: str | None = None,
    code_challenge: str | None = None,
):
    lang, copy = oauth_page_copy(request)
    methods = _oauth_method_choices_for_company(
        request,
        company,
        redirect_to,
        client_timezone=client_timezone,
        client_device_id=client_device_id,
        code_challenge=code_challenge,
    )
    for method in methods:
        method['button_label'] = copy['continue_with'].format(label=method['label'])
    return render(
        request,
        'authapi/oauth_method_select.html',
        {
            'page_language': lang,
            'copy': copy,
            'company_name': company.name,
            'methods': methods,
            'multiple_methods': len(methods) > 1,
        },
    )


def _finalize_shellui_oauth_login(
    request,
    *,
    user: User,
    company: Company,
    provider: str,
    redirect_to: str,
    avatar_url: str | None,
    client_tz: str = '',
    client_dev: str | None = None,
    token_delivery: str | None = None,
    code_challenge: str | None = None,
) -> HttpResponse:
    from apps.agents.mcp_signin import finish_mcp_signin, is_mcp_signin_redirect
    from apps.authapi.cli_device import finish_cli_signin, is_cli_signin_redirect

    if is_cli_signin_redirect(redirect_to):
        response = finish_cli_signin(request, user=user, company=company, auth_method=provider)
        if response.status_code in (301, 302):
            auth_metrics.record_successful_login(provider, company_id=company.id)
            record_login_event(
                request=request,
                outcome=LoginOutcome.SUCCESS,
                provider=provider,
                user=user,
                company=company,
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
        return response

    if is_mcp_signin_redirect(redirect_to):
        # MCP connector sign-in: start the identity session, issue no app tokens.
        response = finish_mcp_signin(request, user=user, company=company, method=provider)
        if response.status_code in (301, 302):
            auth_metrics.record_successful_login(provider, company_id=company.id)
            record_login_event(
                request=request,
                outcome=LoginOutcome.SUCCESS,
                provider=provider,
                user=user,
                company=company,
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
        return response
    from apps.authapi.identity_session import establish_identity_session

    if not establish_identity_session(request, user, company=company, method=provider):
        _notify_user_logged_in_for_oauth(request, user)
    from apps.authapi.identity_session import current_browser_session_key

    payload = _issue_shellui_tokens(
        user,
        company=company,
        avatar_url=avatar_url,
        oauth_provider=provider,
        browser_session_key=current_browser_session_key(request),
    )
    auth_metrics.record_successful_login(provider, company_id=company.id)
    record_login_event(
        request=request,
        outcome=LoginOutcome.SUCCESS,
        provider=provider,
        user=user,
        company=company,
        client_timezone=client_tz,
        client_device_id=client_dev,
    )
    delivery_mode = _resolve_token_delivery(request=request, stored=token_delivery)
    location = _build_oauth_login_redirect(
        user=user,
        company=company,
        redirect_to=redirect_to,
        payload=payload,
        provider=provider,
        token_delivery=delivery_mode,
        code_challenge=code_challenge,
    )
    return client_redirect_response(
        request,
        location,
        succeeded=client_redirect_reports_success(location),
    )


def _render_oauth_confirm_page(
    request,
    *,
    user: User,
    company: Company,
    provider: str,
    redirect_to: str,
    avatar_url: str | None,
    company_oauth_client_id: int | None = None,
    client_tz: str = '',
    client_dev: str | None = None,
    error_message: str | None = None,
    token_delivery: str | None = None,
    code_challenge: str | None = None,
):
    confirm_token = build_oauth_confirm_token(
        user_id=user.id,
        company_id=company.id,
        provider=provider,
        redirect_to=redirect_to,
        avatar_url=avatar_url,
        company_oauth_client_id=company_oauth_client_id,
        client_timezone=client_tz or None,
        client_device_id=client_dev,
        token_delivery=token_delivery,
        code_challenge=code_challenge,
    )
    confirm_url = request.build_absolute_uri(reverse('shellui-oauth-confirm'))
    switch_account_url = f'{confirm_url}?{urlencode({"action": "switch", "confirm_token": confirm_token})}'
    display_name = user.get_full_name() or user.email or user.get_username()
    lang, copy = oauth_page_copy(request)
    provider_label = _provider_display_label(provider)
    methods = _oauth_method_choices_for_company(
        request,
        company,
        redirect_to,
        current_provider=provider,
        client_timezone=client_tz or None,
        client_device_id=client_dev,
        code_challenge=code_challenge,
    )
    for method in methods:
        method['instead_label'] = copy['use_instead'].format(label=method['label'])
    return render(
        request,
        'authapi/oauth_confirm.html',
        {
            'page_language': lang,
            'copy': copy,
            'company_name': company.name,
            'display_name': display_name,
            'email': user.email or '',
            'avatar_url': avatar_url or '',
            'initials': _user_display_initials(user, display_name),
            'provider': provider,
            'provider_label': provider_label,
            'via_label': copy['via'].format(provider=provider_label),
            'continue_as_label': copy['continue_as'].format(name=display_name),
            'use_another_label': copy['use_another'].format(provider=provider_label),
            'github_hint': copy['github_hint'].format(provider=provider_label),
            'confirm_token': confirm_token,
            'confirm_url': confirm_url,
            'switch_account_url': switch_account_url,
            'methods': methods,
            'error_message': error_message,
        },
    )
