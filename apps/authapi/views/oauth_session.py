"""OAuth session code redeem and legacy code exchange."""

from django.core.cache import cache

from drf_spectacular.utils import (
    OpenApiResponse,
    extend_schema,
    extend_schema_view,
)
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.actions.user_hooks import emit_oauth_user_created_if_new
from apps.companies.access import apply_company_join
from apps.companies.redirect_allowlist import validate_redirect_uri_for_company

from .. import metrics as auth_metrics
from ..client_pkce import (
    error_code_for_pkce_message,
    presented_pkce_error,
)
from ..login_audit import (
    LoginOutcome,
    record_login_event,
)
from ..oauth_errors import ShelluiOAuthError
from ..oauth_session_code import (
    OAUTH_SESSION_CODE_PARAM,
    redeem_oauth_session_code,
)
from ..serializers import (
    ShellUIOAuthExchangeSerializer,
    ShellUIOAuthSessionExchangeSerializer,
)
from ..throttling import rate_limit

from .access import _required_company_from_request
from .tokens import _issue_shellui_tokens
from .user_helpers import _notify_user_logged_in_for_oauth
from .oauth_http import (
    _OAUTH_SIGNIN_FAILED_DETAIL,
    _OAUTH_SIGNIN_FAILED_REASON,
    _join_denied_response,
)
from .oauth_identity import (
    _link_social_account,
    _login_id_token_claims,
    _oauth_id_token_invalid_response,
    _oauth_provider_error_response,
    _resolve_oauth_login_user,
)
from .oauth_client_lookup import _get_company_oauth_client


@extend_schema_view(
    post=extend_schema(
        tags=['auth-social'],
        summary='Exchange one-time OAuth session code for Shellui tokens',
        description=(
            'Preferred token delivery after OAuth login (H-03). The browser is redirected to '
            f'`redirect_to?{OAUTH_SESSION_CODE_PARAM}=…` instead of a URL fragment. '
            'POST the code with the same `redirect_to` URL and the S256 `code_verifier`. '
            'Every redirect, including http(s), requires that verifier. For an http(s) redirect '
            'the Origin header is required and must match the redirect origin. A missing Origin '
            'is rejected. A custom-scheme redirect skips the Origin check only after the '
            'verifier matches, because a desktop app has no matching browser origin.'
        ),
        auth=[],
        request=ShellUIOAuthSessionExchangeSerializer,
        responses={
            200: OpenApiResponse(description='Shellui token payload'),
            400: OpenApiResponse(description='Invalid or expired auth code'),
        },
    ),
)
@rate_limit('token_exchange')
class ShellUIOAuthSessionView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        serializer = ShellUIOAuthSessionExchangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        payload, err = redeem_oauth_session_code(
            code=validated['auth_code'],
            redirect_to=validated['redirect_to'],
            request_origin=(request.headers.get('Origin') or '').strip() or None,
            code_verifier=validated.get('code_verifier') or None,
        )
        if err or not payload:
            body = {'error': err or 'Invalid auth code.'}
            pkce_code = error_code_for_pkce_message(err)
            if pkce_code:
                body['error_code'] = pkce_code
            return Response(body, status=status.HTTP_400_BAD_REQUEST)
        return Response(payload)


@extend_schema_view(
    post=extend_schema(
        tags=['auth-social'],
        summary='Exchange OAuth code for Shellui tokens',
        description=(
            'Deprecated for new shells: use /api/v1/authorize and /api/v1/oauth/session. '
            'Still used by older SPA callbacks that receive provider ?code= directly. '
            'Requires S256 PKCE (`code_challenge`, `code_challenge_method=S256`, and `code_verifier`) '
            'on every redirect, including http(s). Exchanges the provider authorization code and '
            'returns Shellui tokens as JSON.'
        ),
        auth=[],
        request=ShellUIOAuthExchangeSerializer,
        responses={
            200: OpenApiResponse(description='Token payload returned'),
            400: OpenApiResponse(description='Invalid payload or provider exchange failure'),
        },
    ),
)
@rate_limit('oauth')
class ShellUIOAuthExchangeView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        from apps.authapi.views import exchange_code_for_token, fetch_provider_userinfo

        company, company_err = _required_company_from_request(request)
        if company_err:
            return company_err
        serializer = ShellUIOAuthExchangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        provider = str(validated['provider']).strip().lower()
        code = str(validated['code']).strip()
        company_oauth_client_id = validated.get('company_oauth_client_id')
        _, oauth_client_err = _get_company_oauth_client(company, provider, company_oauth_client_id)
        if oauth_client_err:
            return Response({'error': oauth_client_err}, status=status.HTTP_400_BAD_REQUEST)
        redirect_uri, rerr = validate_redirect_uri_for_company(
            company=company,
            request=request,
            redirect_uri_raw=validated['redirect_uri'],
        )
        if rerr or not redirect_uri:
            return Response({'error': rerr or 'Invalid redirect_uri.'}, status=status.HTTP_400_BAD_REQUEST)
        pkce_err = presented_pkce_error(request.data)
        if pkce_err:
            return Response({'error': pkce_err[0], 'error_code': pkce_err[1]}, status=status.HTTP_400_BAD_REQUEST)
        client_tz = validated.get('client_timezone') or ''
        client_dev = validated.get('client_device_id') or None
        try:
            token_bundle = exchange_code_for_token(
                provider=provider,
                code=code,
                redirect_uri=redirect_uri,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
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
                )
            userinfo = fetch_provider_userinfo(
                provider,
                token_bundle.access_token,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                redirect_uri=redirect_uri,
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
            )
        except Exception:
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
            return _join_denied_response(decision=join)
        _notify_user_logged_in_for_oauth(request, user)
        payload = _issue_shellui_tokens(user, company=company, avatar_url=avatar_url, oauth_provider=provider)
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
        return Response(payload, status=status.HTTP_200_OK)
