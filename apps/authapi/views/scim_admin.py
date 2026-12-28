"""Admin SCIM status, tokens, and auth methods."""

from datetime import (
    datetime,
    timezone,
)

from django.conf import settings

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
from apps.companies.models import Company
from apps.scim.models import CompanyScimToken
from apps.scim.provisioning_events import (
    last_provisioning_error_payload,
    recent_provisioning_events_payload,
)
from apps.scim.tokens import generate_scim_token

from ..permissions import ShellUIPermission
from ..serializers import (
    ShellUIAdminAuthMethodsUpdateSerializer,
    ShellUIAdminScimTokenCreateSerializer,
    ShellUIOpenAPISerializer,
)

from .access import (
    _agent_cannot_change_signin_or_credentials_response,
    _require_staff_or_company_owner,
)
from .oauth_client_lookup import (
    _company_oauth_clients,
    _enabled_oauth_providers,
)


def _scim_base_url_for_company(request, company: Company) -> str:
    from apps.scim.routing import scim_path_prefix_for_company

    return request.build_absolute_uri(scim_path_prefix_for_company(company))


def _active_scim_token_count(company: Company) -> int:
    return CompanyScimToken.objects.filter(company=company, revoked_at__isnull=True).count()


def _login_lockout_response(
    company: Company,
    *,
    enable_magic_link: bool | None = None,
    removed_client_ids: tuple[int, ...] = (),
) -> Response | None:
    """
    Refuse a change that would leave the company with no sign-in method at all.

    Only the company magic-link flag counts, not the deployment kill switch, which is an
    operator decision.
    """
    magic_on = company.enable_magic_link if enable_magic_link is None else enable_magic_link
    if magic_on:
        return None
    if any(row.pk not in removed_client_ids for row in _company_oauth_clients(company)):
        return None
    return Response(
        {
            'error': (
                'Keep at least one sign-in method for this company. '
                'Enable magic link or another provider first.'
            ),
            'error_code': 'login_method_required',
        },
        status=status.HTTP_400_BAD_REQUEST,
    )


def _auth_methods_admin_payload(company: Company) -> dict:
    from apps.authapi.magic_link import magic_link_enabled_for_company, magic_link_globally_enabled

    providers = _enabled_oauth_providers(company)
    company_magic = bool(getattr(company, 'enable_magic_link', True))
    effective_magic = magic_link_enabled_for_company(company)
    oauth_on = bool(providers)
    methods: list[str] = []
    if effective_magic:
        methods.append('magic_link')
    if oauth_on:
        methods.append('oauth')
    return {
        'enable_magic_link': company_magic,
        'magic_link_effective': effective_magic,
        'magic_link_globally_enabled': magic_link_globally_enabled(),
        'enable_oauth': oauth_on,
        'oauth_providers': providers,
        'methods': methods,
    }


def _scim_status_payload(request, company: Company) -> dict:
    active_count = _active_scim_token_count(company)
    configured = active_count > 0
    return {
        'enabled': bool(getattr(settings, 'SCIM_ENABLED', True)),
        'base_url': _scim_base_url_for_company(request, company),
        'configured': configured,
        'active_token_count': active_count,
        'directory_read_only': False,
        'scim_groups_read_only': configured,
        'last_provisioning_error': last_provisioning_error_payload(company),
        'recent_provisioning_events': recent_provisioning_events_payload(company),
    }


def _scim_token_row(row: CompanyScimToken, *, include_token: str | None = None) -> dict:
    payload = {
        'id': str(row.id),
        'name': row.name or '',
        'token_prefix': row.token_prefix,
        'created_at': row.created_at,
        'revoked_at': row.revoked_at,
        'last_used_at': row.last_used_at,
        'is_active': row.revoked_at is None,
    }
    if include_token:
        payload['token'] = include_token
    return payload


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_scim_status'),
        responses={**ADMIN_API_ERRORS},
        tags=['scim'],
    ),
)
class ShellUIAdminScimStatusView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        return Response(_scim_status_payload(request, company))


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_scim_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['scim'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_scim_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['scim'],
        request=ShellUIAdminScimTokenCreateSerializer,
    ),
)
class ShellUIAdminScimTokenListCreateView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        qs = CompanyScimToken.objects.filter(company=company).order_by('-created_at')
        return Response({'results': [_scim_token_row(t) for t in qs]})

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        if not getattr(settings, 'SCIM_ENABLED', True):
            return Response(
                {'error': 'SCIM is not enabled on this identity deployment.'},
                status=status.HTTP_403_FORBIDDEN,
            )
        serializer = ShellUIAdminScimTokenCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        name = str(serializer.validated_data.get('name') or '').strip()[:200]
        raw, prefix, digest = generate_scim_token()
        row = CompanyScimToken.objects.create(
            company=company,
            token_prefix=prefix,
            token_hash=digest,
            name=name,
        )
        from apps.actions.token_hooks import emit_scim_token_created

        emit_scim_token_created(company, row)
        return Response(
            _scim_token_row(row, include_token=raw),
            status=status.HTTP_201_CREATED,
        )


@extend_schema_view(
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_revoke_scim_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['scim'],
    ),
)
class ShellUIAdminScimTokenRevokeView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def post(self, request, token_id):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyScimToken.objects.get(pk=token_id, company=company)
        except CompanyScimToken.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        if row.revoked_at is None:
            row.revoked_at = datetime.now(timezone.utc)
            row.save(update_fields=['revoked_at'])
            from apps.actions.token_hooks import emit_scim_token_revoked

            emit_scim_token_revoked(company, row)
        return Response(_scim_token_row(row))


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_auth_methods'),
        responses={**ADMIN_API_ERRORS},
        tags=['auth-admin'],
    ),
    patch=extend_schema(
        **mcp_extend_schema_kwargs('identity_update_auth_methods'),
        responses={**ADMIN_API_ERRORS},
        tags=['auth-admin'],
        request=ShellUIAdminAuthMethodsUpdateSerializer,
    ),
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_auth_methods'),
        responses={**ADMIN_API_ERRORS},
        tags=['auth-admin'],
        request=ShellUIAdminAuthMethodsUpdateSerializer,
    ),
)
class ShellUIAdminAuthMethodsView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer
    schema_patch_keeps_required = True

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        return Response(_auth_methods_admin_payload(company))

    def _update(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIAdminAuthMethodsUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if 'enable_magic_link' not in serializer.validated_data:
            return Response(
                {'error': 'Provide enable_magic_link (boolean).'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        enable_magic_link = bool(serializer.validated_data['enable_magic_link'])
        blocked = _login_lockout_response(company, enable_magic_link=enable_magic_link)
        if blocked:
            return blocked
        company.enable_magic_link = enable_magic_link
        company.save(update_fields=['enable_magic_link'])
        return Response(_auth_methods_admin_payload(company))

    def patch(self, request):
        return self._update(request)

    def put(self, request):
        return self._update(request)
