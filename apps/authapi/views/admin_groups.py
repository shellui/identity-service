"""Admin group list and detail."""

from django.db import IntegrityError
from django.db.models import Count

from drf_spectacular.utils import (
    extend_schema,
    extend_schema_view,
)
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.actions.scim_hooks import (
    emit_group_created,
    emit_group_deleted,
    emit_group_updated,
)
from apps.authapi.openapi_admin import (
    ADMIN_API_ERRORS,
    mcp_extend_schema_kwargs,
)
from apps.companies.group_display_name import first_display_name_conflict
from apps.companies.models import (
    Company,
    CompanyGroup,
)
from apps.scim.models import ScimProvisioningEvent
from apps.scim.provisioning_events import (
    OPERATION_CREATE,
    OPERATION_RENAME,
    record_group_display_name_conflict,
)

from ..permissions import ShellUIPermission
from ..serializers import (
    ShellUIAdminGroupCreateSerializer,
    ShellUIAdminGroupUpdateSerializer,
    ShellUIOpenAPISerializer,
)

from .access import _require_staff_or_company_owner


def _admin_group_row(g: CompanyGroup) -> dict:
    return {
        'id': g.id,
        'display_name': g.display_name,
        'source': g.source,
        'user_count': getattr(g, 'user_count', g.members.count()),
    }


def _admin_group_display_name_conflict_response(
    company: Company,
    display_name: str,
    *,
    exclude_pk: int | None = None,
    operation: str = OPERATION_CREATE,
) -> Response | None:
    existing = first_display_name_conflict(company, display_name, exclude_pk=exclude_pk)
    if existing is None:
        return None
    record_group_display_name_conflict(
        company=company,
        display_name=display_name,
        conflict=existing,
        channel=ScimProvisioningEvent.CHANNEL_ADMIN,
        operation=operation,
        scim_token=None,
    )
    if existing.source == CompanyGroup.SOURCE_SCIM:
        return Response(
            {
                'error': (
                    'A SCIM-provisioned group already uses this display name. '
                    'Change or remove it in the IdP, or pick another name for this manual group.'
                ),
            },
            status=status.HTTP_409_CONFLICT,
        )
    return Response(
        {'error': 'A group with this display name already exists.'},
        status=status.HTTP_409_CONFLICT,
    )


def _forbid_scim_group_admin_mutation(group: CompanyGroup) -> Response | None:
    if group.source == CompanyGroup.SOURCE_SCIM:
        return Response(
            {
                'error': (
                    'This group is managed by SCIM provisioning and cannot be '
                    'modified or deleted via the admin API.'
                ),
            },
            status=status.HTTP_403_FORBIDDEN,
        )
    return None


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
        request=ShellUIAdminGroupCreateSerializer,
    ),
)
class ShellUIAdminGroupListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        rows = list(
            CompanyGroup.objects.filter(company=company)
            .annotate(user_count=Count('members', distinct=True))
            .values('id', 'display_name', 'source', 'user_count')
            .order_by('display_name')
        )
        return Response(rows)

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        serializer = ShellUIAdminGroupCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        display_name = str(serializer.validated_data['display_name']).strip()
        if not display_name:
            return Response({'error': 'Group display name is required.'}, status=status.HTTP_400_BAD_REQUEST)
        conflict = _admin_group_display_name_conflict_response(
            company,
            display_name,
            operation=OPERATION_CREATE,
        )
        if conflict:
            return conflict
        try:
            g = CompanyGroup.objects.create(
                company=company,
                display_name=display_name,
                source=CompanyGroup.SOURCE_MANUAL,
            )
        except IntegrityError:
            retry = _admin_group_display_name_conflict_response(
                company,
                display_name,
                operation=OPERATION_CREATE,
            )
            if retry:
                return retry
            raise
        emit_group_created(company, g)
        return Response(_admin_group_row(g), status=status.HTTP_201_CREATED)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
    ),
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
        request=ShellUIAdminGroupUpdateSerializer,
    ),
    patch=extend_schema(
        **mcp_extend_schema_kwargs('identity_update_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
        request=ShellUIAdminGroupUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
    ),
)
class ShellUIAdminGroupDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer
    schema_patch_keeps_required = True

    def get(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            g = CompanyGroup.objects.filter(company=company).annotate(user_count=Count('members', distinct=True)).get(pk=pk)
        except CompanyGroup.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(_admin_group_row(g))

    def put(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            g = CompanyGroup.objects.filter(company=company).annotate(user_count=Count('members', distinct=True)).get(pk=pk)
        except CompanyGroup.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        blocked = _forbid_scim_group_admin_mutation(g)
        if blocked:
            return blocked
        serializer = ShellUIAdminGroupUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        display_name = str(serializer.validated_data['display_name']).strip()
        if not display_name:
            return Response({'error': 'Group display name is required.'}, status=status.HTTP_400_BAD_REQUEST)
        conflict = _admin_group_display_name_conflict_response(
            company,
            display_name,
            exclude_pk=g.pk,
            operation=OPERATION_RENAME,
        )
        if conflict:
            return conflict
        renamed = g.display_name != display_name
        g.display_name = display_name
        try:
            g.save(update_fields=['display_name'])
        except IntegrityError:
            retry = _admin_group_display_name_conflict_response(
                company,
                display_name,
                exclude_pk=g.pk,
                operation=OPERATION_RENAME,
            )
            if retry:
                return retry
            raise
        if renamed:
            emit_group_updated(company, g, changed_fields=['display_name'])
        g = CompanyGroup.objects.filter(company=company).annotate(user_count=Count('members', distinct=True)).get(pk=g.pk)
        return Response(_admin_group_row(g))

    def patch(self, request, pk):
        return self.put(request, pk)

    def delete(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            g = CompanyGroup.objects.filter(company=company).get(pk=pk)
        except CompanyGroup.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        blocked = _forbid_scim_group_admin_mutation(g)
        if blocked:
            return blocked
        emit_group_deleted(company, g)
        g.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
