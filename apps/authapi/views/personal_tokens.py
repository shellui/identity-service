"""Personal access token list, create, and revoke."""

from datetime import (
    datetime,
    timezone,
)

from drf_spectacular.utils import (
    extend_schema,
    extend_schema_view,
)
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.authapi.openapi_admin import (
    ADMIN_API_ERRORS,
    mcp_extend_schema_kwargs,
)

from ..models import PersonalAccessToken
from ..permissions import ShellUIPermission
from ..serializers import (
    ShellUIOpenAPISerializer,
    ShellUIPersonalAccessTokenCreateSerializer,
)
from ..throttling import rate_limit

from .access import (
    _agent_cannot_change_signin_or_credentials_response,
    _require_authenticated_company_member,
)
from .tokens import _issue_personal_access_token


def _personal_access_token_row(t: PersonalAccessToken, *, include_access_token: str | None = None) -> dict:
    row = {
        'id': str(t.id),
        'user_id': t.user_id,
        'read_only': t.read_only,
        'name': t.name or '',
        'app_id': t.app_id,
        'created_at': t.created_at,
        'last_used_at': t.last_used_at,
        'revoked_at': t.revoked_at,
    }
    if include_access_token:
        row['access_token'] = include_access_token
    return row


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_personal_access_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['personal-access-tokens'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_personal_access_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['personal-access-tokens'],
        request=ShellUIPersonalAccessTokenCreateSerializer,
    ),
)
@rate_limit('pat', identity=lambda request: str(getattr(getattr(request, 'user', None), 'pk', '') or ''))
class ShellUIPersonalAccessTokenListCreateView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        user, company, err = _require_authenticated_company_member(request)
        if err:
            return err
        qs = PersonalAccessToken.objects.filter(company=company, user=user).order_by('-created_at')
        return Response({'results': [_personal_access_token_row(t) for t in qs]})

    def post(self, request):
        user, company, err = _require_authenticated_company_member(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIPersonalAccessTokenCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        read_only = bool(serializer.validated_data.get('read_only'))
        name = serializer.validated_data.get('name') or ''
        row, access_token_str = _issue_personal_access_token(
            user,
            company,
            read_only=read_only,
            name=name,
            app_id=serializer.validated_data.get('app_id') or None,
        )
        return Response(
            _personal_access_token_row(row, include_access_token=access_token_str),
            status=status.HTTP_201_CREATED,
        )


@extend_schema_view(
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_revoke_personal_access_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['personal-access-tokens'],
    ),
)
@rate_limit('pat', identity=lambda request: str(getattr(getattr(request, 'user', None), 'pk', '') or ''))
class ShellUIPersonalAccessTokenRevokeView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def post(self, request, key_id):
        user, company, err = _require_authenticated_company_member(request)
        if err:
            return err
        try:
            row = PersonalAccessToken.objects.get(pk=key_id, company=company, user=user)
        except PersonalAccessToken.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        if row.revoked_at is not None:
            return Response({'error': 'Already revoked.'}, status=status.HTTP_400_BAD_REQUEST)
        row.revoked_at = datetime.now(timezone.utc)
        row.save(update_fields=['revoked_at'])
        return Response(_personal_access_token_row(row))
