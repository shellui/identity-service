"""Admin OAuth redirect allowlist and hosting sync."""

from django.db import IntegrityError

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
from apps.companies.models import CompanyOAuthRedirect
from apps.companies.redirect_allowlist import normalize_allowlist_origin

from ..permissions import ShellUIPermission
from ..serializers import (
    ShellUIAdminOAuthRedirectCreateSerializer,
    ShellUIAdminOAuthRedirectUpdateSerializer,
    ShellUIHostingOAuthRedirectDeleteSerializer,
    ShellUIHostingOAuthRedirectSyncSerializer,
    ShellUIOpenAPISerializer,
)

from .access import (
    _agent_cannot_change_signin_or_credentials_response,
    _require_enabled_company_member,
    _require_staff_or_company_owner,
)


def _oauth_redirect_payload(row: CompanyOAuthRedirect) -> dict:
    return {
        'id': row.id,
        'base_url': row.base_url,
        'label': row.label or '',
        'source': row.source or CompanyOAuthRedirect.SOURCE_MANUAL,
        'is_active': bool(row.is_active),
        'created_at': row.created_at.isoformat() if row.created_at else None,
    }


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
        request=ShellUIAdminOAuthRedirectCreateSerializer,
    ),
)
class ShellUIAdminOAuthRedirectListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        rows = CompanyOAuthRedirect.objects.filter(company=company).order_by('id')
        return Response([_oauth_redirect_payload(r) for r in rows])

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIAdminOAuthRedirectCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        stored, nerr = normalize_allowlist_origin(validated['base_url'])
        if nerr or not stored:
            return Response({'error': nerr or 'Invalid base_url.'}, status=status.HTTP_400_BAD_REQUEST)
        try:
            row = CompanyOAuthRedirect.objects.create(
                company=company,
                base_url=stored,
                label=str(validated.get('label') or '').strip()[:150],
                source=str(validated.get('source') or CompanyOAuthRedirect.SOURCE_MANUAL),
                is_active=bool(validated.get('is_active', True)),
            )
        except IntegrityError:
            return Response(
                {'error': 'This origin is already on the allowlist for this company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(_oauth_redirect_payload(row), status=status.HTTP_201_CREATED)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
    ),
    patch=extend_schema(
        **mcp_extend_schema_kwargs('identity_update_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
        request=ShellUIAdminOAuthRedirectUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
    ),
)
class ShellUIAdminOAuthRedirectDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyOAuthRedirect.objects.get(pk=pk, company=company)
        except CompanyOAuthRedirect.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(_oauth_redirect_payload(row))

    def patch(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        try:
            row = CompanyOAuthRedirect.objects.get(pk=pk, company=company)
        except CompanyOAuthRedirect.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        serializer = ShellUIAdminOAuthRedirectUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        if 'base_url' in validated:
            stored, nerr = normalize_allowlist_origin(validated['base_url'])
            if nerr or not stored:
                return Response({'error': nerr or 'Invalid base_url.'}, status=status.HTTP_400_BAD_REQUEST)
            row.base_url = stored
        if 'label' in validated:
            row.label = str(validated.get('label') or '').strip()[:150]
        if 'is_active' in validated:
            row.is_active = bool(validated['is_active'])
        try:
            row.save()
        except IntegrityError:
            return Response(
                {'error': 'This origin is already on the allowlist for this company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        row.refresh_from_db()
        return Response(_oauth_redirect_payload(row))

    def delete(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyOAuthRedirect.objects.get(pk=pk, company=company)
        except CompanyOAuthRedirect.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        row.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema_view(
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_hosting_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
        request=ShellUIHostingOAuthRedirectSyncSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_hosting_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
        request=ShellUIHostingOAuthRedirectDeleteSerializer,
    ),
)
class ShellUIHostingOAuthRedirectSyncView(APIView):
    """
    Hosting-service forwards the caller's identity JWT after create/delete of a preview site.
    Only staff or company owners may upsert/delete ``source=hosting`` origins for their company.
    """

    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def put(self, request):
        from apps.companies.redirect_allowlist import normalize_allowlist_origin

        _actor, company, err = _require_enabled_company_member(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIHostingOAuthRedirectSyncSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        origin, nerr = normalize_allowlist_origin(validated['base_url'])
        if nerr or not origin:
            return Response({'error': nerr or 'Invalid base_url.'}, status=status.HTTP_400_BAD_REQUEST)
        label = str(validated.get('label') or '').strip()[:150]
        row, created = CompanyOAuthRedirect.objects.get_or_create(
            company=company,
            base_url=origin,
            defaults={
                'label': label,
                'source': CompanyOAuthRedirect.SOURCE_HOSTING,
                'is_active': True,
            },
        )
        if not created:
            row.label = label or row.label
            row.source = CompanyOAuthRedirect.SOURCE_HOSTING
            row.is_active = True
            row.save(update_fields=['label', 'source', 'is_active'])
        return Response(
            _oauth_redirect_payload(row),
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    def delete(self, request):
        from apps.companies.redirect_allowlist import normalize_allowlist_origin

        _actor, company, err = _require_enabled_company_member(request)
        if err:
            return err
        serializer = ShellUIHostingOAuthRedirectDeleteSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        origin, nerr = normalize_allowlist_origin(validated['base_url'])
        if nerr or not origin:
            return Response({'error': nerr or 'Invalid base_url.'}, status=status.HTTP_400_BAD_REQUEST)
        CompanyOAuthRedirect.objects.filter(
            company=company,
            base_url=origin,
            source=CompanyOAuthRedirect.SOURCE_HOSTING,
        ).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
