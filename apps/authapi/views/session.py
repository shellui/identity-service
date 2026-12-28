"""Token refresh and logout."""

from datetime import (
    datetime,
    timedelta,
    timezone,
)

from django.conf import settings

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

from config.request_context import url_without_query

from ..permissions import ShellUIPermission
from ..refresh_sessions import (
    denylist_access_jti,
    revoke_refresh_by_jti,
    revoke_refresh_session,
    revoke_session_by_sid,
    validate_refresh_session,
)
from ..serializers import (
    ShellUILogoutSerializer,
    ShellUIRefreshTokenSerializer,
)
from ..throttling import rate_limit
from ..tokens import ShellUIRefreshToken
from ..user_activity import touch_user_last_seen

from .common import (
    User,
    logger,
)
from .access import (
    _authenticate_bearer_user,
    _required_company_for_token_refresh,
    _required_company_from_request,
)
from .tokens import _issue_shellui_tokens
from .user_helpers import _normalize_avatar_url


@extend_schema_view(
    post=extend_schema(
        tags=['auth-session'],
        summary='Refresh access token using refresh token',
        description=(
            'Issue a new Shellui token pair from a valid refresh token. '
            'Send `refresh_token` in the JSON body. Bearer access token is optional; '
            'when omitted, `company_id` is taken from the refresh token.'
        ),
        parameters=[
            OpenApiParameter(
                name='grant_type',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description='Must be refresh_token.',
            ),
        ],
        request=ShellUIRefreshTokenSerializer,
        responses={
            200: OpenApiResponse(description='New access_token and refresh_token payload'),
            400: OpenApiResponse(description='Unsupported grant_type or missing refresh_token'),
            401: OpenApiResponse(description='Invalid refresh token'),
        },
    ),
)
@rate_limit('token_refresh')
class ShellUITokenView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        logger.info(
            'token refresh request origin=%s referer=%s ua=%s',
            request.headers.get('Origin') or '-',
            # Path only: the Referer query can carry shellui_auth_code or other one-time secrets.
            url_without_query(request.headers.get('Referer')) or '-',
            (request.headers.get('User-Agent') or '-')[:120],
        )
        grant_type = request.GET.get('grant_type') or request.data.get('grant_type')
        if grant_type != 'refresh_token':
            return Response(
                {'error': 'Only grant_type=refresh_token is supported.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        refresh_token = request.data.get('refresh_token')
        if not isinstance(refresh_token, str) or not refresh_token.strip():
            return Response({'error': 'Missing refresh_token.'}, status=status.HTTP_400_BAD_REQUEST)
        try:
            refresh = ShellUIRefreshToken(refresh_token)
            user_id = refresh.get('user_id')
            user = User.objects.get(pk=user_id)
        except Exception:
            return Response({'error': 'Invalid refresh token.'}, status=status.HTTP_401_UNAUTHORIZED)

        session, session_err = validate_refresh_session(refresh)
        if session_err:
            return Response({'error': session_err}, status=status.HTTP_401_UNAUTHORIZED)

        actor = _authenticate_bearer_user(request)
        if actor is not None and int(actor.pk) != int(user.pk):
            return Response(
                {'error': 'Refresh token does not belong to authenticated user.'},
                status=status.HTTP_403_FORBIDDEN,
            )

        company, company_err = _required_company_for_token_refresh(request, refresh=refresh, user=user)
        if company_err:
            return company_err

        prior_meta = refresh.get('user_metadata')
        prior_avatar = None
        if isinstance(prior_meta, dict):
            prior_avatar = _normalize_avatar_url(prior_meta.get('avatar_url'))

        prior_app = refresh.get('app_metadata')
        prior_auth_time = refresh.get('auth_time')
        touch_user_last_seen(user)

        assert session is not None
        refresh_lifetime = None
        session_max_exp = None
        staff_cap = refresh.get('cli_staff_session_exp')
        if staff_cap is not None:
            try:
                cap_i = int(staff_cap)
            except (TypeError, ValueError):
                cap_i = None
            now_i = int(datetime.now(timezone.utc).timestamp())
            if cap_i is None or cap_i <= now_i:
                revoke_refresh_session(session)
                return Response({'error': 'Refresh token expired.'}, status=status.HTTP_401_UNAUTHORIZED)
            remaining = max(1, cap_i - now_i)
            normal = settings.SIMPLE_JWT['REFRESH_TOKEN_LIFETIME']
            refresh_lifetime = min(normal, timedelta(seconds=remaining)) if isinstance(normal, timedelta) else timedelta(seconds=remaining)
            session_max_exp = cap_i
        prior_auth_int = None
        if prior_auth_time is not None:
            try:
                prior_auth_int = int(prior_auth_time)
            except (TypeError, ValueError):
                prior_auth_int = None
        from django.db import transaction

        from apps.companies.models import CompanyMembership

        with transaction.atomic():
            # Same row the membership save locks, so this mint cannot land after a disable's revoke.
            membership = (
                CompanyMembership.objects.select_for_update().filter(company=company, user=user).first()
            )
            session.refresh_from_db()
            if session.revoked_at is not None:
                return Response({'error': 'Refresh token has been revoked.'}, status=status.HTTP_401_UNAUTHORIZED)
            if membership is None or not membership.is_enabled:
                return Response(
                    {
                        'error': 'Company access is disabled. Contact an administrator.',
                        'error_code': 'access_pending',
                    },
                    status=status.HTTP_403_FORBIDDEN,
                )
            revoke_refresh_session(session)
            payload = _issue_shellui_tokens(
                user,
                company=company,
                avatar_url=prior_avatar,
                prior_app_metadata=prior_app if isinstance(prior_app, dict) else None,
                prior_auth_time=prior_auth_int,
                family_id=session.family_id,
                refresh_lifetime=refresh_lifetime,
                session_max_exp=session_max_exp,
                session_kind=session.kind,
                session_user_agent=session.user_agent,
                browser_session_key=session.browser_session_key,
            )
        return Response(payload)


@extend_schema_view(
    post=extend_schema(
        tags=['auth-session'],
        summary='Logout current session',
        description=(
            'Shellui-compatible logout endpoint. Requires a valid Bearer access token; '
            '`company_id` may be omitted when the JWT includes `company_id`. '
            'Revokes the local session and tokens, then returns. Back-channel logout is sent afterward.'
        ),
        responses={
            200: OpenApiResponse(description='Logout acknowledged'),
            401: OpenApiResponse(description='Missing or invalid Bearer token'),
        },
    ),
)
class ShellUILogoutView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUILogoutSerializer

    def post(self, request):
        _company, company_err = _required_company_from_request(request, user=request.user)
        if company_err:
            return company_err

        request_auth = getattr(request, 'auth', None)
        if request_auth is not None and hasattr(request_auth, 'get'):
            access_jti = request_auth.get('jti')
            access_exp = request_auth.get('exp')
            if access_jti and access_exp is not None:
                denylist_access_jti(str(access_jti), exp_unix=int(access_exp))
            sid = request_auth.get('sid')
            if sid:
                revoke_session_by_sid(sid)

        refresh_token = request.data.get('refresh_token')
        if isinstance(refresh_token, str) and refresh_token.strip():
            try:
                refresh = ShellUIRefreshToken(refresh_token.strip())
                revoke_refresh_by_jti(str(refresh.get('jti') or ''))
            except Exception:
                pass

        from apps.federation.backchannel import schedule_backchannel_logout

        schedule_backchannel_logout(user=request.user)
        from apps.federation.session import forget_provider_session

        forget_provider_session(request)
        return Response({'success': True})
