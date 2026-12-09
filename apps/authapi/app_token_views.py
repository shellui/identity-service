"""``POST /api/v1/app-token``: a short-lived token for one app (``aud`` is ``app:<id>``).

The shell calls it with its session token and hands the result to that app's frame only.
identity-service checks the app id format, not whether the app is installed: each app backend
checks its own entitlements. See docs/supabase.md.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from django.conf import settings
from django.utils import timezone as dj_timezone
from drf_spectacular.utils import OpenApiResponse, extend_schema, inline_serializer
from rest_framework import serializers, status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.settings import api_settings

from .app_tokens import KIND_APP, app_audience, apply_supabase_claims, is_valid_app_id
from .models import RefreshTokenSession
from .permissions import ShellUIPermission
from .serializers import ShellUIOpenAPISerializer
from .throttling import check_rate_limit
from .tokens import ShellUIAppAccessToken

logger = logging.getLogger(__name__)

ISSUED_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token'


def _refusal(message: str, code: int = status.HTTP_401_UNAUTHORIZED) -> Response:
    return Response({'error': message}, status=code)


def _session_bearer_error(request, user, company) -> Response | None:
    """Only a live shell session access token may mint. Not a PAT, an agent or an app token."""
    claims = request.auth
    if claims is None or not hasattr(claims, 'get'):
        return _refusal('A session access token is required.')
    if claims.get('token_type') != 'access' or claims.get('pat_id') is not None:
        return _refusal('A session access token is required.')
    if claims.get('agent_id') is not None or str(claims.get('sub') or '').startswith('agent:'):
        return _refusal('A session access token is required.')
    expected_aud = api_settings.AUDIENCE
    if expected_aud and claims.get('aud') != expected_aud:
        return _refusal('A session access token is required.')
    try:
        token_company_id = int(claims.get('company_id'))
        session_id = uuid.UUID(str(claims.get('sid')))
    except (TypeError, ValueError):
        return _refusal('A session access token is required.')
    if token_company_id != company.pk:
        return _refusal('The token is for another company.', status.HTTP_403_FORBIDDEN)
    live = RefreshTokenSession.objects.filter(
        pk=session_id,
        user_id=user.pk,
        company_id=company.pk,
        revoked_at__isnull=True,
        expires_at__gt=dj_timezone.now(),
    ).exists()
    if not live:
        return _refusal('The session has ended.')
    return None


@extend_schema(
    tags=['auth-session'],
    summary='Mint a token for one app',
    description=(
        'Returns a short-lived access token with `aud` `app:` plus the app id '
        '(a string, for example `app:acme/kanban`) and '
        '`role` `authenticated`, for an app backend such as a Supabase project. '
        'Requires a shell session access token. PATs, agent tokens and app tokens are refused. '
        'Shellui services do not accept the returned token.'
    ),
    request=inline_serializer('AppTokenRequest', {'app_id': serializers.CharField(max_length=80)}),
    responses={
        200: OpenApiResponse(description='App token (RFC 8693 response shape)'),
        400: OpenApiResponse(description='Invalid app_id'),
        401: OpenApiResponse(description='Missing, invalid or non-session token'),
        403: OpenApiResponse(description='Not a member of the token company, or company being deleted'),
        404: OpenApiResponse(description='App tokens are turned off (APP_TOKENS_ENABLED=false)'),
        429: OpenApiResponse(description='Rate limited'),
    },
)
class ShellUIAppTokenView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def post(self, request):
        from .views import (
            _is_user_company_owner,
            _refuse_deleting_company,
            _require_authenticated_company_member,
            _user_group_names,
        )

        if not getattr(settings, 'APP_TOKENS_ENABLED', True):
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        user, company, err = _require_authenticated_company_member(request)
        if err:
            return err
        refused = _session_bearer_error(request, user, company)
        if refused is not None:
            return refused
        limited = check_rate_limit(request, scope='app_token', identity=f'user:{user.pk}')
        if limited is not None:
            return limited
        body = request.data if isinstance(request.data, dict) else {}
        app_id = body.get('app_id')
        if not is_valid_app_id(app_id):
            return Response(
                {
                    'error': 'Invalid app_id. Use lowercase letters, digits and hyphens, '
                    'with at most one "/", up to 80 characters.',
                    'error_code': 'invalid_app_id',
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        _refuse_deleting_company(company)

        claims = request.auth
        access = ShellUIAppAccessToken.for_user(user)
        access.set_exp(lifetime=settings.APP_TOKEN_LIFETIME)
        access['aud'] = app_audience(app_id)
        access['email'] = user.email
        access['company_id'] = company.pk
        name = user.get_full_name() or user.get_username()
        access['user_metadata'] = {
            'name': name,
            'full_name': name,
            'is_company_owner': _is_user_company_owner(user, company),
            'groups': _user_group_names(user, company),
        }
        prior_app_metadata = claims.get('app_metadata')
        provider = prior_app_metadata.get('provider') if isinstance(prior_app_metadata, dict) else None
        access['app_metadata'] = {'provider': provider} if isinstance(provider, str) else {}
        if claims.get('auth_time') is not None:
            access['auth_time'] = claims.get('auth_time')
        access['sid'] = str(claims.get('sid'))
        apply_supabase_claims(access, user, KIND_APP)

        token = str(access)
        expires_at = int(access['exp'])
        now_ts = int(datetime.now(timezone.utc).timestamp())
        # Never log the token itself.
        logger.info(
            'app token issued user_id=%s company_id=%s app_id=%s jti=%s',
            user.pk,
            company.pk,
            app_id,
            access['jti'],
        )
        return Response(
            {
                'access_token': token,
                'token_type': 'Bearer',
                'issued_token_type': ISSUED_TOKEN_TYPE,
                'audience': access['aud'],
                'expires_in': max(0, expires_at - now_ts),
                'expires_at': expires_at,
            },
            headers={'Cache-Control': 'no-store'},
        )
