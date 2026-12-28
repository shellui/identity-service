"""JSON social authorize and login endpoints."""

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
    PkceError,
    parse_client_pkce,
    presented_pkce_error,
)
from ..login_audit import (
    LoginOutcome,
    record_login_event,
)
from ..oauth import build_authorize_url
from ..oauth_errors import ShelluiOAuthError
from ..oauth_state import (
    build_oauth_state,
    oauth_state_nonce_cookie_value,
)
from ..serializers import (
    ProviderAuthorizeSerializer,
    ProviderCallbackSerializer,
)
from ..throttling import rate_limit

from .access import _required_company_from_request
from .tokens import _issue_tokens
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
from .oauth_client_lookup import (
    _get_company_oauth_client,
    _parse_company_oauth_client_id,
)


@extend_schema_view(
    get=extend_schema(
        tags=['auth-social'],
        summary='Get social provider authorize URL',
        description=(
            'Generate an OAuth2 authorize URL for GitHub, Google, or Microsoft. '
            'Requires S256 PKCE (`code_challenge` and `code_challenge_method=S256`) on every redirect.'
        ),
        auth=[],
        responses={200: OpenApiResponse(description='Authorization URL generated')},
    )
)
@rate_limit('oauth')
class SocialAuthorizeView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, provider: str):
        company, company_err = _required_company_from_request(request)
        if company_err:
            return company_err
        company_oauth_client_id = _parse_company_oauth_client_id(request.GET.get('company_oauth_client_id'))
        _, oauth_client_err = _get_company_oauth_client(company, provider, company_oauth_client_id)
        if oauth_client_err:
            return Response({'error': oauth_client_err}, status=status.HTTP_400_BAD_REQUEST)
        serializer = ProviderAuthorizeSerializer(data=request.query_params)
        serializer.is_valid(raise_exception=True)
        redirect_uri, rerr = validate_redirect_uri_for_company(
            company=company,
            request=request,
            redirect_uri_raw=serializer.validated_data['redirect_uri'],
        )
        if rerr or not redirect_uri:
            return Response({'error': rerr or 'Invalid redirect_uri.'}, status=status.HTTP_400_BAD_REQUEST)
        try:
            code_challenge = parse_client_pkce(
                request.GET.get('code_challenge'),
                request.GET.get('code_challenge_method'),
                required=True,
            )
        except PkceError as exc:
            return Response({'error': exc.message, 'error_code': exc.error_code}, status=status.HTTP_400_BAD_REQUEST)
        state, state_nonce = build_oauth_state(
            provider=provider,
            redirect_to=redirect_uri,
            company_id=company.id,
            company_oauth_client_id=company_oauth_client_id,
            code_challenge=code_challenge or None,
        )
        try:
            authorize_url = build_authorize_url(
                provider=provider,
                redirect_uri=redirect_uri,
                state=state,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                oauth_nonce=state_nonce,
            )
        except ShelluiOAuthError as exc:
            return Response({'error': exc.message, 'error_code': exc.code}, status=exc.status_code)
        response = Response({'provider': provider, 'authorize_url': authorize_url})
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


@extend_schema_view(
    post=extend_schema(
        tags=['auth-social'],
        summary='Login with social provider',
        description=(
            'Exchange OAuth code and return JWT tokens plus user profile. '
            'Requires S256 PKCE (`code_challenge`, `code_challenge_method=S256`, and `code_verifier`) '
            'on every redirect, including http(s).'
        ),
        auth=[],
        request=ProviderCallbackSerializer,
        responses={200: OpenApiResponse(description='Authenticated successfully')},
    )
)
@rate_limit('oauth')
class SocialLoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request, provider: str):
        from apps.authapi.views import exchange_code_for_token, fetch_provider_userinfo

        company, company_err = _required_company_from_request(request)
        if company_err:
            return company_err
        company_oauth_client_id = _parse_company_oauth_client_id(
            request.data.get('company_oauth_client_id') or request.GET.get('company_oauth_client_id')
        )
        _, oauth_client_err = _get_company_oauth_client(company, provider, company_oauth_client_id)
        if oauth_client_err:
            return Response({'error': oauth_client_err}, status=status.HTTP_400_BAD_REQUEST)
        serializer = ProviderCallbackSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        redirect_uri, rerr = validate_redirect_uri_for_company(
            company=company,
            request=request,
            redirect_uri_raw=serializer.validated_data['redirect_uri'],
        )
        if rerr or not redirect_uri:
            return Response({'error': rerr or 'Invalid redirect_uri.'}, status=status.HTTP_400_BAD_REQUEST)
        pkce_err = presented_pkce_error(request.data)
        if pkce_err:
            return Response({'error': pkce_err[0], 'error_code': pkce_err[1]}, status=status.HTTP_400_BAD_REQUEST)

        client_tz = serializer.validated_data.get('client_timezone') or ''
        client_dev = serializer.validated_data.get('client_device_id') or None
        try:
            token_bundle = exchange_code_for_token(
                provider=provider,
                code=serializer.validated_data['code'],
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
        token_payload = _issue_tokens(user, company=company)
        return Response(token_payload, status=status.HTTP_200_OK)
