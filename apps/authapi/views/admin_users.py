"""Admin user list and detail."""

from django.core.cache import cache
from django.db.models import Q

from drf_spectacular.utils import (
    OpenApiParameter,
    OpenApiResponse,
    extend_schema,
    extend_schema_view,
)
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.actions.scim_hooks import emit_group_membership_changed
from apps.actions.user_hooks import (
    emit_user_updated_if_changed,
    profile_snapshot,
)
from apps.authapi.openapi_admin import (
    ADMIN_API_ERRORS,
    mcp_extend_schema_kwargs,
)
from apps.companies.access import (
    ERROR_LAST_ENABLED_OWNER,
    is_company_access_enabled,
    is_last_enabled_owner,
    notify_user_access_enabled,
    set_company_access,
)
from apps.companies.models import (
    Company,
    CompanyGroup,
)

from ..account_lifecycle import delete_user_for_company
from ..models import UserPreference
from ..permissions import ShellUIPermission
from ..self_service_delete import (
    LAST_COMPANY_OWNER,
    sole_owner_companies,
)
from ..serializers import (
    ShellUIAdminUserUpdateSerializer,
    ShellUIOpenAPISerializer,
    UserPreferenceSerializer,
)

from .common import (
    User,
    _SHELLUI_JWT_PRIVILEGED_METADATA_KEYS,
    admin_only_user_fields_response,
)
from .access import (
    _agent_cannot_touch_owner_response,
    _is_user_company_owner,
    _require_staff_or_company_owner,
)
from .user_helpers import (
    _admin_user_group_rows,
    _enrich_user_metadata_avatar,
    _last_seen_at_for_user,
    _user_preferences_payload,
)


def _admin_user_payload(user: User, company: Company) -> dict:
    cache_key = f"shellui:user_metadata:{user.id}"
    user_metadata = cache.get(cache_key) or {
        'name': user.get_full_name() or user.get_username(),
        'full_name': user.get_full_name() or user.get_username(),
        'avatar_url': None,
        'is_staff': bool(user.is_staff),
    }
    user_metadata['is_staff'] = bool(user.is_staff)
    user_metadata['is_company_owner'] = _is_user_company_owner(user, company)
    user_metadata['is_company_admin'] = False
    user_metadata['shelluiPreferences'] = _user_preferences_payload(user)
    group_rows = _admin_user_group_rows(user, company)
    user_metadata['groups'] = [row['display_name'] for row in group_rows]
    user_metadata['last_seen_at'] = _last_seen_at_for_user(user)
    _enrich_user_metadata_avatar(user, user_metadata)
    # `is_active` here means company membership access for this tenant (not User.is_active).
    return {
        'id': user.id,
        'email': user.email,
        'username': user.username,
        'first_name': user.first_name or '',
        'last_name': user.last_name or '',
        'is_staff': user.is_staff,
        'is_company_owner': _is_user_company_owner(user, company),
        'is_active': is_company_access_enabled(company, user),
        'groups': group_rows,
        'user_metadata': user_metadata,
    }


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_users'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-users'],
        parameters=[
            OpenApiParameter(
                name='q',
                type=str,
                location=OpenApiParameter.QUERY,
                description='Search email, username, name, or numeric id.',
            ),
            OpenApiParameter(name='page', type=int, location=OpenApiParameter.QUERY, required=False),
            OpenApiParameter(name='page_size', type=int, location=OpenApiParameter.QUERY, required=False),
        ],
    ),
)
class ShellUIAdminUserListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err

        raw_q = request.GET.get('q', '') or ''
        q = raw_q.strip()
        try:
            page = max(1, int(request.GET.get('page') or 1))
            page_size = min(100, max(1, int(request.GET.get('page_size') or 20)))
        except (TypeError, ValueError):
            return Response(
                {'error': 'Invalid page or page_size.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        qs = (
            User.objects.filter(companies=company).distinct().order_by('-id').select_related('activity').prefetch_related('groups')
        )
        if q:
            q_filter = (
                Q(email__icontains=q)
                | Q(username__icontains=q)
                | Q(first_name__icontains=q)
                | Q(last_name__icontains=q)
            )
            if q.isdigit():
                q_filter |= Q(pk=int(q))
            qs = qs.filter(q_filter)

        total = qs.count()
        start = (page - 1) * page_size
        results = [_admin_user_payload(u, company) for u in qs[start : start + page_size]]
        return Response(
            {
                'count': total,
                'page': page,
                'page_size': page_size,
                'results': results,
            }
        )


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_users'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-users'],
    ),
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_users'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-users'],
        request=ShellUIAdminUserUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_users'),
        tags=['directory-users'],
        responses={**ADMIN_API_ERRORS, 
            204: OpenApiResponse(description='User removed from the company'),
            400: OpenApiResponse(description='Caller tried to delete themselves'),
            403: OpenApiResponse(description='Not staff or owner, or owner targeting a staff user'),
            404: OpenApiResponse(description='User is not a member of this company'),
            409: OpenApiResponse(description='User is the only owner of an affected company'),
        },
    ),
)
class ShellUIAdminUserDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            target = User.objects.select_related('activity').get(pk=pk, companies=company)
        except User.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(_admin_user_payload(target, company))

    def put(self, request, pk):
        actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            target = User.objects.select_related('activity').get(pk=pk, companies=company)
        except User.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)

        admin_only = admin_only_user_fields_response(request.data)
        if admin_only is not None:
            return admin_only

        serializer = ShellUIAdminUserUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data

        if 'is_active' in validated:
            refused = _agent_cannot_touch_owner_response(request, company, target)
            if refused is not None:
                return refused

        if validated.get('is_active') is False and is_last_enabled_owner(company, target):
            return Response(
                {
                    'error': 'Add another owner before disabling the last owner of this company.',
                    'error_code': ERROR_LAST_ENABLED_OWNER,
                },
                status=status.HTTP_409_CONFLICT,
            )

        if target.pk == actor.pk:
            if validated.get('is_active') is False:
                return Response(
                    {'error': 'You cannot disable your own company access.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        before = profile_snapshot(target, company)

        def emit_profile():
            profile_before = before
            payload = validated.get('data')
            if not (isinstance(payload, dict) and 'avatar_url' in payload):
                profile_before = {
                    **before,
                    'avatar_url': profile_snapshot(target, company)['avatar_url'],
                }
            emit_user_updated_if_changed(company, target, source='admin', before=profile_before)

        was_company_enabled = is_company_access_enabled(company, target)
        update_fields: list[str] = []
        if 'first_name' in validated:
            target.first_name = validated['first_name']
            update_fields.append('first_name')
        if 'last_name' in validated:
            target.last_name = validated['last_name']
            update_fields.append('last_name')
        if update_fields:
            target.save(update_fields=list(dict.fromkeys(update_fields)))

        if 'is_active' in validated:
            set_company_access(company, target, enabled=bool(validated['is_active']))
            if (not was_company_enabled) and bool(validated['is_active']):
                notify_user_access_enabled(company, target)

        if 'group_ids' in validated:
            requested_ids = set(validated['group_ids'])
            scim_in_request = CompanyGroup.objects.filter(
                company=company,
                source=CompanyGroup.SOURCE_SCIM,
                pk__in=requested_ids,
            )
            if scim_in_request.exists():
                scim_ids = sorted(scim_in_request.values_list('pk', flat=True))
                emit_profile()
                return Response(
                    {
                        'error': (
                            'SCIM-managed groups cannot be changed through admin user PATCH. '
                            f'Remove SCIM group ids from group_ids: {scim_ids}.'
                        ),
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )
            manual_groups = CompanyGroup.objects.filter(
                company=company,
                source=CompanyGroup.SOURCE_MANUAL,
            ).order_by('id')
            existing_manual_ids = set(manual_groups.values_list('id', flat=True))
            missing_ids = sorted(requested_ids - existing_manual_ids)
            if missing_ids:
                emit_profile()
                return Response(
                    {'error': f'Unknown manual group ids for this company: {missing_ids}.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            current_ids = set(target.company_groups.filter(pk__in=existing_manual_ids).values_list('pk', flat=True))
            for g in manual_groups:
                if g.id in requested_ids and g.id not in current_ids:
                    g.members.add(target)
                    emit_group_membership_changed(company, g, change='members_added', user_ids=[target.pk])
                elif g.id not in requested_ids and g.id in current_ids:
                    g.members.remove(target)
                    emit_group_membership_changed(company, g, change='members_removed', user_ids=[target.pk])

        data = validated.get('data')
        if isinstance(data, dict):
            data = {k: v for k, v in data.items() if k not in _SHELLUI_JWT_PRIVILEGED_METADATA_KEYS}
            cache_key = f"shellui:user_metadata:{target.id}"
            current = cache.get(cache_key) or {}
            merged = {**current, **data}
            merged.pop('last_seen_at', None)
            merged['is_staff'] = bool(target.is_staff)
            merged['is_company_owner'] = _is_user_company_owner(target, company)
            merged['is_company_admin'] = False
            cache.set(cache_key, merged, timeout=60 * 60 * 24 * 30)
            incoming_preferences = merged.get('shelluiPreferences')
            if isinstance(incoming_preferences, dict):
                pref_serializer = UserPreferenceSerializer(data=incoming_preferences)
                if pref_serializer.is_valid():
                    preference, _ = UserPreference.objects.get_or_create(user=target)
                    pvalidated = pref_serializer.validated_data
                    if 'themeName' in pvalidated:
                        preference.theme_name = pvalidated['themeName']
                    if 'language' in pvalidated:
                        preference.language = pvalidated['language']
                    if 'region' in pvalidated:
                        preference.region = pvalidated['region']
                    if 'colorScheme' in pvalidated:
                        preference.color_scheme = pvalidated['colorScheme']
                    preference.save()
                    merged['shelluiPreferences'] = _user_preferences_payload(target)
            else:
                merged['shelluiPreferences'] = _user_preferences_payload(target)

        emit_profile()
        return Response(_admin_user_payload(target, company))

    def delete(self, request, pk):
        actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            target = User.objects.get(pk=pk, companies=company)
        except User.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)

        refused = _agent_cannot_touch_owner_response(request, company, target)
        if refused is not None:
            return refused
        if target.pk == actor.pk:
            return Response(
                {'error': 'You cannot delete yourself here. Delete your account from Settings.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if target.is_staff and not actor.is_staff:
            return Response(
                {'error': 'Only staff may delete a staff user.'},
                status=status.HTTP_403_FORBIDDEN,
            )
        orphaned = sole_owner_companies(target, company)
        if orphaned:
            names = ', '.join(c.name for c in orphaned)
            return Response(
                {
                    'error': f'This user is the only owner of {names}. Add another owner first.',
                    'error_code': LAST_COMPANY_OWNER,
                    'companies': [{'id': c.pk, 'name': c.name} for c in orphaned],
                },
                status=status.HTTP_409_CONFLICT,
            )

        delete_user_for_company(target, company, source='admin')
        return Response(status=status.HTTP_204_NO_CONTENT)
