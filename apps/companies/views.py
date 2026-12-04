from drf_spectacular.utils import extend_schema, extend_schema_view
from apps.authapi.openapi_admin import ADMIN_API_ERRORS, mcp_extend_schema_kwargs
from rest_framework import mixins, status, viewsets
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.actions.emit import emit_event_if_rules
from apps.actions.user_hooks import emit_profile_snapshots, snapshot_profiles_for_ids

from apps.agents.mcp_signin import is_company_member
from apps.agents.permissions import is_agent_request

from .access import accessible_companies
from .models import Company
from .serializers import CompanySerializer, CompanyUpdateSerializer


def _changes_desktop_sign_in(company: Company, validated: dict) -> bool:
    """True when the request would change where a desktop app's sign-in can redirect.

    A scheme added to ``desktop_redirect_schemes``, or the dev scheme switched on, lets an app
    the caller names receive the sign-in code, so agents may not change either. Sending the
    values the company already has is not a change.
    """
    if 'desktop_redirect_schemes' in validated:
        if sorted(validated['desktop_redirect_schemes'] or []) != sorted(company.desktop_redirect_schemes or []):
            return True
    if 'allow_desktop_dev_scheme' in validated:
        if bool(validated['allow_desktop_dev_scheme']) != bool(company.allow_desktop_dev_scheme):
            return True
    return False


@extend_schema_view(
    list=extend_schema(
        tags=['companies'],
        **mcp_extend_schema_kwargs('identity_list_companies'),
        responses={200: CompanySerializer(many=True), **ADMIN_API_ERRORS},
    ),
    retrieve=extend_schema(
        tags=['companies'],
        **mcp_extend_schema_kwargs('identity_get_companies'),
        responses={200: CompanySerializer, **ADMIN_API_ERRORS},
    ),
    partial_update=extend_schema(
        tags=['companies'],
        **mcp_extend_schema_kwargs('identity_update_companies'),
        request=CompanyUpdateSerializer,
        responses={200: CompanySerializer, **ADMIN_API_ERRORS},
    ),
    update=extend_schema(
        tags=['companies'],
        **mcp_extend_schema_kwargs('identity_replace_companies'),
        request=CompanyUpdateSerializer,
        responses={200: CompanySerializer, **ADMIN_API_ERRORS},
    ),
)
class CompanyViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    serializer_class = CompanySerializer
    permission_classes = [IsAuthenticated]
    queryset = Company.objects.none()

    def get_queryset(self):
        return accessible_companies(self.request.user)

    def update(self, request, *args, **kwargs):
        return self.partial_update(request, *args, **kwargs)

    def partial_update(self, request, *args, **kwargs):
        company = self.get_object()
        is_owner = company.owners.filter(pk=request.user.pk).exists() and is_company_member(
            company, request.user
        )
        is_staff = bool(
            getattr(request.user, 'is_staff', False) or getattr(request.user, 'is_superuser', False)
        )
        if not is_owner and not is_staff:
            return Response({'error': 'Forbidden'}, status=status.HTTP_403_FORBIDDEN)

        if 'verified_email_domains' in request.data:
            return Response(
                {'error': 'verified_email_domains is managed by Shellui operators, not company admins.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        serializer = CompanyUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        if not is_owner and any(
            key in validated for key in ('name', 'owner_ids', 'access_mode', 'allowed_email_domains')
        ):
            return Response({'error': 'Forbidden'}, status=status.HTTP_403_FORBIDDEN)

        if 'owner_ids' in validated and is_agent_request(request):
            # An agent acts as the person who created it, but who owns a project is a human
            # decision. No approval mode lets an agent grant, move or remove ownership.
            return Response(
                {
                    'error': 'Agents cannot change who owns a company.',
                    'error_code': 'agent_cannot_change_owners',
                },
                status=status.HTTP_403_FORBIDDEN,
            )

        if is_agent_request(request) and _changes_desktop_sign_in(company, validated):
            from apps.authapi.views import _agent_cannot_change_signin_or_credentials_response

            return _agent_cannot_change_signin_or_credentials_response(request)

        if is_agent_request(request) and 'mcp_enabled' in validated:
            if bool(validated['mcp_enabled']) != bool(company.mcp_enabled):
                return Response(
                    {
                        'error': 'Agents cannot change whether MCP is enabled.',
                        'error_code': 'agent_cannot_change_mcp_enabled',
                    },
                    status=status.HTTP_403_FORBIDDEN,
                )

        if 'owner_ids' in validated and not validated['owner_ids']:
            return Response(
                {
                    'error': 'A company needs at least one owner.',
                    'error_code': 'company_owner_required',
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        update_fields: list[str] = []
        mcp_changed = False
        previous_mcp_enabled = bool(company.mcp_enabled)
        if 'name' in validated:
            company.name = validated['name']
            update_fields.append('name')
        if 'access_mode' in validated:
            company.access_mode = validated['access_mode']
            update_fields.append('access_mode')
        if 'allowed_email_domains' in validated:
            company.allowed_email_domains = validated['allowed_email_domains']
            update_fields.append('allowed_email_domains')
        if 'desktop_redirect_schemes' in validated:
            company.desktop_redirect_schemes = validated['desktop_redirect_schemes']
            update_fields.append('desktop_redirect_schemes')
        if 'allow_desktop_dev_scheme' in validated:
            company.allow_desktop_dev_scheme = validated['allow_desktop_dev_scheme']
            update_fields.append('allow_desktop_dev_scheme')
        if 'mcp_enabled' in validated:
            company.mcp_enabled = validated['mcp_enabled']
            update_fields.append('mcp_enabled')
            mcp_changed = previous_mcp_enabled != bool(company.mcp_enabled)
        if update_fields:
            company.save(update_fields=update_fields)
        if mcp_changed:
            emit_event_if_rules(
                'identity.company.mcp_enabled.changed',
                company,
                {
                    'user_id': request.user.pk,
                    'email': getattr(request.user, 'email', '') or '',
                    'username': getattr(request.user, 'username', '') or '',
                    'source': 'rest',
                    'state': 'on' if company.mcp_enabled else 'off',
                    'previous_state': 'on' if previous_mcp_enabled else 'off',
                },
            )

        if 'owner_ids' in validated:
            owner_ids = validated['owner_ids']
            members_qs = company.members.filter(pk__in=owner_ids)
            if members_qs.count() != len(set(owner_ids)):
                return Response(
                    {'error': 'All owners must be members of this company.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            before_ids = set(company.owners.values_list('pk', flat=True))
            befores = snapshot_profiles_for_ids(company, before_ids.symmetric_difference(owner_ids))
            company.owners.set(members_qs)
            emit_profile_snapshots(company, befores, source='rest')

        return Response(CompanySerializer(company).data)
