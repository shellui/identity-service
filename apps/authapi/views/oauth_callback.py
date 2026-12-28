"""Browser OAuth callback."""

from urllib.parse import urlencode

from django.core.cache import cache
from django.http import HttpResponseRedirect
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt

from drf_spectacular.utils import (
    OpenApiParameter,
    OpenApiResponse,
    extend_schema,
    extend_schema_view,
)
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.actions.user_hooks import emit_oauth_user_created_if_new
from apps.authapi.signin_error import request_wants_html
from apps.companies.access import (
    JoinDecision,
    apply_company_join,
    is_company_access_enabled,
)
from apps.companies.models import Company
from apps.companies.redirect_allowlist import (
    client_redirect_error_code,
    validate_redirect_to_for_company,
)

from ..login_audit import (
    LoginOutcome,
    oauth_provider_redirect_uri,
    record_login_event,
)
from ..oauth import should_skip_oauth_confirm
from ..oauth_errors import ShelluiOAuthError
from ..oauth_state import (
    apple_oauth_bridge_cookie_value,
    consume_apple_form_post_state_once,
    consume_apple_oauth_bridge_payload,
    consume_oauth_pkce_verifier,
    parse_oauth_state,
    stash_apple_oauth_bridge_payload,
    verify_oauth_state_request,
)
from ..serializers import ShellUIOpenAPISerializer
from ..throttling import rate_limit

from .common import logger
from .oauth_http import (
    _OAUTH_SIGNIN_FAILED_DETAIL,
    _OAUTH_SIGNIN_FAILED_REASON,
    _join_denied_response,
    _shellui_oauth_bounce_or_json,
)
from .oauth_identity import (
    _link_social_account,
    _login_id_token_claims,
    _oauth_id_token_invalid_response,
    _oauth_provider_error_response,
    _resolve_oauth_login_user,
)
from .oauth_client_lookup import (
    _enabled_oauth_providers,
    _get_company_oauth_client,
)
from .oauth_browser_helpers import (
    _finalize_shellui_oauth_login,
    _render_oauth_confirm_page,
)


@extend_schema_view(
    get=extend_schema(
        tags=['auth-social'],
        summary='Handle OAuth callback and issue Shellui tokens',
        description=(
            'Consume provider callback (code + signed state), exchange code for provider token, '
            'resolve user profile, and redirect to redirect_to with Shellui tokens in the URL hash.'
        ),
        auth=[],
        parameters=[
            OpenApiParameter(
                name='code',
                type=str,
                location=OpenApiParameter.QUERY,
                required=True,
                description='Authorization code returned by OAuth provider.',
            ),
            OpenApiParameter(
                name='state',
                type=str,
                location=OpenApiParameter.QUERY,
                required=True,
                description='Signed state issued by /api/v1/authorize.',
            ),
        ],
        responses={
            302: OpenApiResponse(description='Redirect to frontend with auth payload in URL fragment'),
            400: OpenApiResponse(description='Missing/invalid callback parameters or provider exchange failure'),
        },
    ),
)
@method_decorator(csrf_exempt, name='dispatch')
@rate_limit('oauth')
class ShellUIOAuthCallbackView(APIView):
    permission_classes = [AllowAny]
    serializer_class = ShellUIOpenAPISerializer

    def post(self, request):
        """Apple Sign in with form_post: verify POST, bridge via single-use cookie, 303 to GET."""
        import secrets

        from apps.authapi.oauth_id_token import verify_apple_id_token_for_bridge
        from apps.authapi.oauth import get_social_app_for_client, resolve_oauth_client

        code = (request.POST.get('code') or '').strip()
        state_raw = (request.POST.get('state') or '').strip()
        payload, state_err = parse_oauth_state(state_raw)
        if state_err or not payload:
            return _shellui_oauth_bounce_or_json(
                request,
                message=state_err or 'Invalid OAuth state.',
                error_code='invalid_oauth_state',
                redirect_to_raw=None,
            )
        if str(payload.get('provider') or '').strip().lower() != 'apple':
            return _shellui_oauth_bounce_or_json(
                request,
                message='OAuth callback POST is only supported for Apple.',
                error_code='invalid_oauth_callback_method',
                redirect_to_raw=payload.get('redirect_to'),
            )
        try:
            resolved = resolve_oauth_client(
                'apple',
                company_id=int(payload['company_id']),
                company_oauth_client_id=payload.get('company_oauth_client_id'),
            )
            social_app = get_social_app_for_client(resolved)
        except Exception:
            return _shellui_oauth_bounce_or_json(
                request,
                message='Apple OAuth client is not configured for this company.',
                error_code='oauth_client_unavailable',
                redirect_to_raw=payload.get('redirect_to'),
            )
        bridge_payload: dict = {}
        raw_id_token = (request.POST.get('id_token') or '').strip()
        if raw_id_token:
            try:
                verify_apple_id_token_for_bridge(
                    request,
                    social_app=social_app,
                    id_token=raw_id_token,
                    expected_nonce=str(payload.get('nonce') or ''),
                )
            except Exception:
                return _shellui_oauth_bounce_or_json(
                    request,
                    message=_OAUTH_SIGNIN_FAILED_DETAIL,
                    error_code='invalid_oauth_state',
                    redirect_to_raw=payload.get('redirect_to'),
                )
            bridge_payload['user'] = (request.POST.get('user') or '').strip()
        if not consume_apple_form_post_state_once(state_raw):
            return _shellui_oauth_bounce_or_json(
                request,
                message='OAuth state already used.',
                error_code='invalid_oauth_state',
                redirect_to_raw=payload.get('redirect_to'),
            )
        bridge_token = secrets.token_urlsafe(32)
        stash_apple_oauth_bridge_payload(bridge_token, bridge_payload)
        query = urlencode({'code': code, 'state': state_raw})
        redirect_url = f'{request.build_absolute_uri(request.path)}?{query}'
        response = HttpResponseRedirect(redirect_url, status=303)
        cookie = apple_oauth_bridge_cookie_value(bridge_token)
        response.set_cookie(
            cookie['key'],
            cookie['value'],
            max_age=cookie['max_age'],
            httponly=cookie['httponly'],
            samesite=cookie['samesite'],
            secure=cookie['secure'],
        )
        return response

    def get(self, request):
        from apps.authapi.views import exchange_code_for_token, fetch_provider_userinfo

        code = request.GET.get('code', '').strip()
        state_raw = request.GET.get('state')
        state_payload, state_err = verify_oauth_state_request(state_raw, request)
        if state_err or not state_payload:
            return _shellui_oauth_bounce_or_json(
                request,
                message=state_err or 'Invalid OAuth state.',
                error_code='invalid_oauth_state',
                redirect_to_raw=None,
            )
        provider = state_payload['provider']
        redirect_to_raw = state_payload['redirect_to']
        company_oauth_client_id = state_payload.get('company_oauth_client_id')
        client_tz = state_payload.get('client_timezone') or ''
        client_dev = state_payload.get('client_device_id') or None

        try:
            company = Company.objects.get(pk=int(state_payload['company_id']))
        except (Company.DoesNotExist, TypeError, ValueError):
            return _shellui_oauth_bounce_or_json(
                request,
                message='Company not found.',
                error_code='callback_company',
                redirect_to_raw=redirect_to_raw,
            )
        redirect_to, rerr = validate_redirect_to_for_company(
            company=company,
            request=request,
            redirect_to_raw=redirect_to_raw,
        )
        if rerr or not redirect_to:
            return _shellui_oauth_bounce_or_json(
                request,
                message=rerr or 'Invalid redirect.',
                error_code=client_redirect_error_code(rerr),
                redirect_to_raw=redirect_to_raw,
                company=company,
            )
        if not code:
            return _shellui_oauth_bounce_or_json(
                request,
                message='Missing authorization code.',
                error_code='missing_code',
                redirect_to_raw=redirect_to,
                company=company,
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
        callback_url = oauth_provider_redirect_uri(request)
        from ..oauth_state import OAUTH_APPLE_BRIDGE_COOKIE

        bridge_token = (request.COOKIES.get(OAUTH_APPLE_BRIDGE_COOKIE) or '').strip()
        apple_post = consume_apple_oauth_bridge_payload(bridge_token) if bridge_token else None
        if apple_post:
            request.shellui_apple_oauth_post = apple_post
        try:
            token_bundle = exchange_code_for_token(
                provider=provider,
                code=code,
                redirect_uri=callback_url,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                pkce_code_verifier=consume_oauth_pkce_verifier(state_payload.get('nonce') or ''),
            )
            id_claims = _login_id_token_claims(
                provider=provider,
                token_bundle=token_bundle,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
            )
            if id_claims is None:
                return _oauth_id_token_invalid_response(
                    request=request,
                    provider=provider,
                    company=company,
                    client_tz=client_tz,
                    client_dev=client_dev,
                    redirect_to_raw=redirect_to,
                )
            userinfo = fetch_provider_userinfo(
                provider,
                token_bundle.access_token,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                redirect_uri=callback_url,
                id_token=token_bundle.id_token,
            )
            user, created, profile, resolve_err, resolve_code = _resolve_oauth_login_user(
                provider=provider,
                company=company,
                userinfo=userinfo,
                token_bundle=token_bundle,
                company_oauth_client_id=company_oauth_client_id,
                id_token_claims=id_claims,
            )
            if resolve_err or profile is None or user is None:
                record_login_event(
                    request=request,
                    outcome=LoginOutcome.FAILURE,
                    provider=provider,
                    user=None,
                    company=company,
                    failure_reason=resolve_err or 'oauth_user_resolution_failed',
                    client_timezone=client_tz,
                    client_device_id=client_dev,
                )
                identity_code = resolve_code or 'oauth_identity_failed'
                bounced = _shellui_oauth_bounce_or_json(
                    request,
                    message=resolve_err or 'Could not resolve OAuth account.',
                    error_code=identity_code,
                    redirect_to_raw=redirect_to,
                    company=company,
                )
                if isinstance(bounced, HttpResponseRedirect) or request_wants_html(request):
                    return bounced
                body = {'detail': resolve_err or 'Could not resolve OAuth account.'}
                if resolve_code:
                    body['error_code'] = resolve_code
                return Response(body, status=status.HTTP_400_BAD_REQUEST)
            avatar_url = profile.avatar_url
            email = profile.email
        except ShelluiOAuthError as exc:
            return _oauth_provider_error_response(
                request=request,
                exc=exc,
                provider=provider,
                company=company,
                client_tz=client_tz,
                client_dev=client_dev,
                redirect_to_raw=redirect_to,
            )
        except Exception:
            # Stay below ERROR: Sentry events capture frame locals (client secret, code, tokens).
            logger.warning(
                'OAuth callback failed for provider %r (company %s)',
                provider,
                company.id,
                exc_info=True,
            )
            record_login_event(
                request=request,
                outcome=LoginOutcome.FAILURE,
                provider=provider,
                user=None,
                company=company,
                failure_reason=_OAUTH_SIGNIN_FAILED_REASON,
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
            bounced = _shellui_oauth_bounce_or_json(
                request,
                message=_OAUTH_SIGNIN_FAILED_DETAIL,
                error_code='token_exchange_failed',
                redirect_to_raw=redirect_to,
                company=company,
            )
            if isinstance(bounced, HttpResponseRedirect) or request_wants_html(request):
                return bounced
            return Response(
                {'detail': _OAUTH_SIGNIN_FAILED_DETAIL, 'error_code': 'token_exchange_failed'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        emit_oauth_user_created_if_new(company, user, created=created, oauth_provider=provider)
        join_email = email if profile.email_verified_for_link else None
        join = apply_company_join(company, user, email=join_email)
        _link_social_account(user=user, profile=profile, userinfo=userinfo)

        cache.set(
            f"shellui:user_metadata:{user.id}",
            {
                'name': user.get_full_name() or user.get_username(),
                'full_name': user.get_full_name() or user.get_username(),
                'avatar_url': avatar_url,
            },
            timeout=60 * 60 * 24 * 30,
        )
        if not join.allowed:
            record_login_event(
                request=request,
                outcome=LoginOutcome.FAILURE,
                provider=provider,
                user=user,
                company=company,
                failure_reason=join.error_code or 'access_denied',
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
            return _join_denied_response(decision=join, redirect_to=redirect_to, request=request)
        if should_skip_oauth_confirm(provider, email=email, userinfo=userinfo):
            if not is_company_access_enabled(company, user):
                return _join_denied_response(
                    decision=JoinDecision(
                        allowed=False,
                        error_code='access_denied',
                        message='Access denied for this company.',
                    ),
                    redirect_to=redirect_to,
                    request=request,
                )
            return _finalize_shellui_oauth_login(
                request,
                user=user,
                company=company,
                provider=provider,
                redirect_to=redirect_to,
                avatar_url=avatar_url,
                client_tz=client_tz,
                client_dev=client_dev,
                token_delivery=state_payload.get('token_delivery'),
                code_challenge=state_payload.get('code_challenge'),
            )
        return _render_oauth_confirm_page(
            request,
            user=user,
            company=company,
            provider=provider,
            redirect_to=redirect_to,
            avatar_url=avatar_url,
            company_oauth_client_id=company_oauth_client_id,
            client_tz=client_tz,
            client_dev=client_dev,
            token_delivery=state_payload.get('token_delivery'),
            code_challenge=state_payload.get('code_challenge'),
        )
