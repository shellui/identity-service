"""Admin company OAuth client list and detail."""

from django.db import IntegrityError

from allauth.socialaccount.models import SocialApp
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
from apps.companies.models import CompanyOAuthClient
from apps.companies.oauth_client_uniqueness import find_duplicate_for_social_app

from ..oauth import social_app_catalog_slug
from ..permissions import ShellUIPermission
from ..serializers import (
    ShellUIAdminOAuthClientCreateSerializer,
    ShellUIAdminOAuthClientUpdateSerializer,
    ShellUIOpenAPISerializer,
)

from .access import (
    _agent_cannot_change_signin_or_credentials_response,
    _require_staff_or_company_owner,
)
from .oauth_client_lookup import _supported_oauth_providers
from .oauth_admin_helpers import (
    _oauth_client_payload,
    _oauth_duplicate_provider_response,
    _oauth_social_app_link_response,
)
from .scim_admin import _login_lockout_response


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
        request=ShellUIAdminOAuthClientCreateSerializer,
    ),
)
class ShellUIAdminOAuthClientListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        rows = CompanyOAuthClient.objects.filter(company=company).select_related('social_app').order_by(
            'social_app__provider',
            'social_app__name',
            'id',
        )
        return Response([_oauth_client_payload(r) for r in rows])

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIAdminOAuthClientCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        enabled = set(_supported_oauth_providers())
        try:
            social_app = SocialApp.objects.get(pk=validated['social_app_id'])
        except SocialApp.DoesNotExist:
            return Response({'error': 'SocialApp not found.'}, status=status.HTTP_400_BAD_REQUEST)
        if social_app_catalog_slug(social_app) not in enabled:
            return Response(
                {'error': f"Provider '{social_app.provider}' is not supported."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        link_error = _oauth_social_app_link_response(company, social_app)
        if link_error:
            return link_error
        if not str(social_app.client_id).strip() or not str(social_app.secret).strip():
            return Response(
                {'error': 'Selected SocialApp is missing client_id or secret.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            row = CompanyOAuthClient.objects.create(
                company=company,
                social_app=social_app,
                is_active=bool(validated.get('is_active', True)),
            )
        except IntegrityError:
            duplicate = find_duplicate_for_social_app(company.id, social_app)
            if duplicate is not None:
                return _oauth_duplicate_provider_response(duplicate.social_app_id)
            return Response(
                {'error': 'This SocialApp is already mapped for this company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(_oauth_client_payload(row), status=status.HTTP_201_CREATED)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
    ),
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
        request=ShellUIAdminOAuthClientUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
    ),
)
class ShellUIAdminOAuthClientDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyOAuthClient.objects.get(pk=pk, company=company)
        except CompanyOAuthClient.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(_oauth_client_payload(row))

    def put(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        try:
            row = CompanyOAuthClient.objects.get(pk=pk, company=company)
        except CompanyOAuthClient.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        serializer = ShellUIAdminOAuthClientUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        if 'social_app_id' in validated:
            enabled = set(_supported_oauth_providers())
            try:
                social_app = SocialApp.objects.get(pk=validated['social_app_id'])
            except SocialApp.DoesNotExist:
                return Response({'error': 'SocialApp not found.'}, status=status.HTTP_400_BAD_REQUEST)
            if social_app_catalog_slug(social_app) not in enabled:
                return Response(
                    {'error': f"Provider '{social_app.provider}' is not supported."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            link_error = _oauth_social_app_link_response(
                company,
                social_app,
                exclude_client_pk=row.pk,
            )
            if link_error:
                return link_error
            if not str(social_app.client_id).strip() or not str(social_app.secret).strip():
                return Response(
                    {'error': 'Selected SocialApp is missing client_id or secret.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            row.social_app = social_app
        if 'is_active' in validated:
            if not validated['is_active']:
                blocked = _login_lockout_response(company, removed_client_ids=(row.pk,))
                if blocked:
                    return blocked
            row.is_active = validated['is_active']
        try:
            row.save()
        except IntegrityError:
            return Response(
                {'error': 'This SocialApp is already mapped for this company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        row.refresh_from_db()
        return Response(_oauth_client_payload(row))

    def delete(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyOAuthClient.objects.get(pk=pk, company=company)
        except CompanyOAuthClient.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        blocked = _login_lockout_response(company, removed_client_ids=(row.pk,))
        if blocked:
            return blocked
        row.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
