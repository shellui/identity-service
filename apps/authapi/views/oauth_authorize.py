"""Browser OAuth authorize redirect."""

from django.http import HttpResponseRedirect

from drf_spectacular.utils import (
    OpenApiParameter,
    OpenApiResponse,
    extend_schema,
    extend_schema_view,
)
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.views import APIView

from apps.authapi.signin_error import request_wants_html
from apps.companies.redirect_allowlist import (
    client_redirect_error_code,
    validate_redirect_to_for_company,
)

from ..client_pkce import (
    PkceError,
    parse_client_pkce,
)
from ..login_audit import oauth_provider_redirect_uri
from ..oauth import (
    build_authorize_url,
    get_provider_config,
    get_social_app_for_client,
    resolve_oauth_client,
)
from ..oauth_allauth import split_pkce_authorize_params
from ..oauth_errors import ShelluiOAuthError
from ..oauth_state import (
    build_oauth_state,
    oauth_state_nonce_cookie_value,
    stash_oauth_pkce_verifier,
)
from ..provider_registry import resolve_catalog_slug
from ..throttling import rate_limit

from .access import _required_company_from_request
from .tokens import _resolve_token_delivery
from .oauth_http import _shellui_oauth_bounce_or_json
from .oauth_client_lookup import (
    _enabled_oauth_providers,
    _get_company_oauth_client,
    _parse_company_oauth_client_id,
)
from .oauth_browser_helpers import _render_oauth_method_select_page


@extend_schema_view(
    get=extend_schema(
        tags=['auth-social'],
        summary='Start OAuth authorization redirect',
        description=(
            'Validate the selected provider and redirect the browser to the provider authorization page. '
            'Use this endpoint for browser-based login.'
        ),
        auth=[],
        parameters=[
            OpenApiParameter(
                name='provider',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description=(
                    'OAuth provider slug (github, google, or microsoft). '
                    'When omitted, starts the only enabled provider, or shows a sign-in method picker.'
                ),
            ),
            OpenApiParameter(
                name='redirect_to',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description='Frontend callback URL. Defaults to /login/callback on current host.',
            ),
            OpenApiParameter(
                name='client_timezone',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description=(
                    'Optional IANA timezone from the browser (e.g. Europe/Paris), e.g. from '
                    'Intl.DateTimeFormat().resolvedOptions().timeZone. Stored as a coarse hint only.'
                ),
            ),
            OpenApiParameter(
                name='client_device_id',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description=(
                    'Optional first-party device id (e.g. UUID in localStorage). Sent only as hashed value.'
                ),
            ),
        ],
        responses={
            200: OpenApiResponse(description='Sign-in method picker HTML (when several providers are enabled)'),
            302: OpenApiResponse(description='Redirect to provider authorize URL'),
            400: OpenApiResponse(description='Missing redirect_to or provider not enabled'),
            500: OpenApiResponse(description='Provider is enabled but missing OAuth credentials'),
        },
    ),
)
@rate_limit('oauth')
class ShellUIAuthorizeView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        company, company_err = _required_company_from_request(request)
        if company_err:
            msg = 'Invalid request.'
            data = getattr(company_err, 'data', None)
            if isinstance(data, dict):
                msg = str(data.get('error') or msg)
            bounced = _shellui_oauth_bounce_or_json(
                request,
                message=msg,
                status_code=getattr(company_err, 'status_code', status.HTTP_400_BAD_REQUEST)
                or status.HTTP_400_BAD_REQUEST,
                error_code='authorize_company',
            )
            if isinstance(bounced, HttpResponseRedirect) or request_wants_html(request):
                return bounced
            return company_err
        provider = request.GET.get('provider', '').strip().lower()
        company_oauth_client_id = _parse_company_oauth_client_id(request.GET.get('company_oauth_client_id'))
        client_tz = request.GET.get('client_timezone', '')
        client_dev = request.GET.get('client_device_id', '') or None
        redirect_to, rerr = validate_redirect_to_for_company(
            company=company,
            request=request,
            redirect_to_raw=request.GET.get('redirect_to'),
        )
        if rerr or not redirect_to:
            return _shellui_oauth_bounce_or_json(
                request,
                message=rerr or 'Invalid redirect.',
                error_code=client_redirect_error_code(rerr),
                company=company,
            )
        try:
            code_challenge = parse_client_pkce(
                request.GET.get('code_challenge'),
                request.GET.get('code_challenge_method'),
                required=True,
            )
        except PkceError as exc:
            return _shellui_oauth_bounce_or_json(
                request,
                message=exc.message,
                error_code=exc.error_code,
                redirect_to_raw=redirect_to,
                company=company,
            )
        if not provider:
            enabled = _enabled_oauth_providers(company)
            if not enabled:
                return _shellui_oauth_bounce_or_json(
                    request,
                    message='No OAuth providers are configured for this company.',
                    error_code='provider_disabled',
                    redirect_to_raw=redirect_to,
                )
            if len(enabled) == 1:
                provider = enabled[0]
            else:
                return _render_oauth_method_select_page(
                    request,
                    company=company,
                    redirect_to=redirect_to,
                    client_timezone=client_tz or None,
                    client_device_id=client_dev,
                    code_challenge=code_challenge or None,
                )
        if provider not in _enabled_oauth_providers(company):
            return _shellui_oauth_bounce_or_json(
                request,
                message=f"Provider '{provider}' is not enabled.",
                error_code='provider_disabled',
                redirect_to_raw=redirect_to,
                company=company,
            )
        _row, oauth_client_err = _get_company_oauth_client(company, provider, company_oauth_client_id)
        if oauth_client_err:
            return _shellui_oauth_bounce_or_json(
                request,
                message=oauth_client_err,
                error_code='oauth_client_unavailable',
                redirect_to_raw=redirect_to,
                company=company,
            )
        cfg = get_provider_config(
            provider,
            company_id=company.id,
            company_oauth_client_id=company_oauth_client_id,
        )
        entry_for_cfg = resolve_catalog_slug(provider)
        needs_secret = entry_for_cfg is None or entry_for_cfg.allauth_id != 'saml'
        if not str(cfg.client_id).strip() or (needs_secret and not str(cfg.client_secret).strip()):
            return _shellui_oauth_bounce_or_json(
                request,
                message=(
                    f"Provider '{provider}' is missing OAuth credentials for this company. "
                    'Configure a company OAuth client in Django admin or the Shellui admin API.'
                ),
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                error_code='provider_oauth_misconfigured',
                redirect_to_raw=redirect_to,
                company=company,
            )
        switch_account = str(request.GET.get('switch_account', '')).strip().lower() in ('1', 'true', 'yes')
        token_delivery = _resolve_token_delivery(request=request)
        state, state_nonce = build_oauth_state(
            provider=provider,
            redirect_to=redirect_to,
            company_id=company.id,
            company_oauth_client_id=company_oauth_client_id,
            client_timezone=client_tz or None,
            client_device_id=client_dev,
            token_delivery=token_delivery,
            code_challenge=code_challenge or None,
        )
        resolved_oauth = resolve_oauth_client(
            provider,
            company_id=company.id,
            company_oauth_client_id=company_oauth_client_id,
        )
        social_app = get_social_app_for_client(resolved_oauth)
        pkce_params, pkce_verifier = split_pkce_authorize_params(request, social_app)
        if pkce_verifier:
            stash_oauth_pkce_verifier(state_nonce, pkce_verifier)
        try:
            authorize_url = build_authorize_url(
                provider=provider,
                redirect_uri=oauth_provider_redirect_uri(request),
                state=state,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                switch_account=switch_account,
                pkce_params=pkce_params if pkce_verifier else None,
                oauth_nonce=state_nonce,
            )
        except ShelluiOAuthError as exc:
            return _shellui_oauth_bounce_or_json(
                request,
                message=exc.message,
                status_code=exc.status_code,
                error_code=exc.code,
                redirect_to_raw=redirect_to,
                company=company,
            )
        response = HttpResponseRedirect(authorize_url)
        cookie = oauth_state_nonce_cookie_value(state_nonce)
        response.set_cookie(
            cookie['key'],
            cookie['value'],
            max_age=cookie['max_age'],
            httponly=cookie['httponly'],
            samesite=cookie['samesite'],
            secure=cookie['secure'],
        )
        return response
