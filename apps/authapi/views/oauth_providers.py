"""Admin OAuth provider catalog and social apps."""

from django.contrib.sites.models import Site
from django.db import IntegrityError

from allauth.socialaccount.models import SocialApp
from drf_spectacular.utils import (
    OpenApiParameter,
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
from apps.companies.oauth_client_uniqueness import (
    compute_dedupe_key_for_new_app,
    find_duplicate_company_oauth_client,
    find_duplicate_for_social_app,
)

from ..oauth import social_app_catalog_slug
from ..permissions import ShellUIPermission
from ..provider_registry import (
    get_provider_catalog,
    resolve_catalog_slug,
)
from ..serializers import (
    ShellUIAdminOAuthSocialAppCreateSerializer,
    ShellUIAdminOAuthSocialAppUpdateSerializer,
    ShellUIOpenAPISerializer,
)

from .access import (
    _agent_cannot_change_signin_or_credentials_response,
    _require_staff_or_company_owner,
)
from .oauth_client_lookup import _supported_oauth_providers
from .oauth_admin_helpers import (
    _catalog_provider_payload,
    _generated_social_app_name,
    _identity_oauth_callback_url,
    _merge_social_app_settings,
    _oauth_client_payload,
    _oauth_duplicate_provider_response,
    _oauth_social_app_link_block,
    _oauth_social_app_manage_response,
    _oauth_social_app_payload,
)
from .scim_admin import _login_lockout_response


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_oauth_provider_catalog'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
        parameters=[
            OpenApiParameter(
                name='include_legacy',
                type=bool,
                location=OpenApiParameter.QUERY,
                required=False,
                description='When true, include legacy providers replaced by newer modules.',
            ),
        ],
    ),
)
class ShellUIAdminOAuthProviderCatalogView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        include_legacy = str(request.GET.get('include_legacy', '')).strip().lower() in {
            '1',
            'true',
            'yes',
            'on',
        }
        catalog = get_provider_catalog()
        providers = []
        for entry in catalog.providers:
            if entry.hidden:
                continue
            if entry.legacy and not include_legacy:
                continue
            providers.append(_catalog_provider_payload(request, entry))
        from apps.authapi.oauth_catalog_meta import CONSOLE_LINK_FORMS, CONSOLE_LINK_KINDS

        return Response(
            {
                'catalog_version': catalog.catalog_version,
                'allauth_version': catalog.allauth_version,
                'console_link_kinds': list(CONSOLE_LINK_KINDS),
                'console_link_forms': list(CONSOLE_LINK_FORMS),
                'callback_url': _identity_oauth_callback_url(request),
                'providers': providers,
            }
        )


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_oauth_social_apps'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_oauth_social_apps'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
        request=ShellUIAdminOAuthSocialAppCreateSerializer,
    ),
)
class ShellUIAdminOAuthSocialAppListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        enabled_providers = set(_supported_oauth_providers())
        mappings = CompanyOAuthClient.objects.filter(company=company)
        mapping_pk_by_app = {row.social_app_id: row.pk for row in mappings}
        apps = SocialApp.objects.filter(id__in=mapping_pk_by_app.keys()).order_by('provider', 'name', 'id')
        rows = []
        for app in apps:
            if (
                _oauth_social_app_link_block(
                    company,
                    app,
                    exclude_client_pk=mapping_pk_by_app.get(app.id),
                )
                is not None
            ):
                continue
            rows.append(_oauth_social_app_payload(company, app, request=request))
        return Response(
            {
                'providers': sorted(enabled_providers),
                'social_apps': rows,
            }
        )

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        incoming = request.data.copy() if hasattr(request.data, 'copy') else dict(request.data)
        pre_slug = str(incoming.get('docs_slug') or incoming.get('provider') or '').strip().lower()
        if pre_slug == 'saml':
            incoming.setdefault('client_id', 'saml-auto')
            incoming.setdefault('client_secret', '-')
        serializer = ShellUIAdminOAuthSocialAppCreateSerializer(data=incoming)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        docs_slug = str(validated['docs_slug']).strip().lower()
        entry = resolve_catalog_slug(docs_slug)
        if entry is None or not entry.supported:
            return Response(
                {'error': f"Provider '{docs_slug}' is not supported."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if entry.allauth_id == 'saml':
            from apps.authapi.saml.organization import generate_organization_slug
            from apps.authapi.saml.settings_merge import merge_saml_social_settings

            social_settings, settings_err = merge_saml_social_settings(
                entry,
                validated,
                company_id=company.id,
            )
            if settings_err:
                err_code = settings_err if str(settings_err).startswith('error_code:') else None
                body = {'error_code': err_code.split(':', 1)[1]} if err_code else {'error': settings_err}
                return Response(body, status=status.HTTP_400_BAD_REQUEST)
            from apps.companies.saml_entity_uniqueness import find_cross_company_saml_entity_id_conflict

            idp_block = social_settings.get('idp') if isinstance(social_settings.get('idp'), dict) else {}
            entity_for_uniq = str(idp_block.get('entity_id') or '').strip()
            conflict_app = find_cross_company_saml_entity_id_conflict(
                entity_for_uniq,
                company_id=company.id,
            )
            if conflict_app is not None:
                return Response({'error_code': 'saml_idp_entity_id_in_use'}, status=status.HTTP_400_BAD_REQUEST)
        else:
            social_settings, settings_err, settings_code = _merge_social_app_settings(entry, validated)
            if settings_err:
                return Response(
                    {'error': settings_err, 'error_code': settings_code},
                    status=status.HTTP_400_BAD_REQUEST,
                )
        dedupe_key = compute_dedupe_key_for_new_app(entry, settings=social_settings)
        duplicate = find_duplicate_company_oauth_client(company.id, dedupe_key=dedupe_key)
        if duplicate is not None:
            return _oauth_duplicate_provider_response(duplicate.social_app_id)
        social_settings['created_by_company_id'] = int(company.id)
        org_slug = (
            generate_organization_slug(company_id=company.id)
            if entry.allauth_id == 'saml'
            else str(validated['client_id']).strip()
        )
        client_secret = (
            '-'
            if entry.allauth_id == 'saml'
            else str(validated['client_secret']).strip()
        )
        app = SocialApp.objects.create(
            provider=entry.allauth_id,
            provider_id=entry.social_app_provider_id(),
            name=_generated_social_app_name(entry.docs_slug, company),
            client_id=org_slug,
            secret=client_secret,
            key=str(
                validated.get('extra_settings', {}).get('key')
                or social_settings.get('key')
                or ''
            ).strip(),
            settings=social_settings,
        )
        try:
            current_site = Site.objects.get_current()
            app.sites.add(current_site)
        except Exception:
            pass
        try:
            mapping, _created = CompanyOAuthClient.objects.get_or_create(
                company=company,
                social_app=app,
                defaults={'is_active': True},
            )
        except IntegrityError:
            duplicate = find_duplicate_for_social_app(company.id, app)
            if duplicate is not None:
                app.delete()
                return _oauth_duplicate_provider_response(duplicate.social_app_id)
            raise
        return Response(
            {
                'social_app': _oauth_social_app_payload(company, app, request=request),
                'mapping': _oauth_client_payload(mapping) if mapping else None,
            },
            status=status.HTTP_201_CREATED,
        )


@extend_schema_view(
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_oauth_social_apps'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
        request=ShellUIAdminOAuthSocialAppUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_oauth_social_apps'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
    ),
)
class ShellUIAdminOAuthSocialAppDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def put(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        try:
            app = SocialApp.objects.get(pk=pk)
        except SocialApp.DoesNotExist:
            return Response({'error': 'SocialApp not found.'}, status=status.HTTP_404_NOT_FOUND)
        mapping = CompanyOAuthClient.objects.filter(company=company, social_app=app).first()
        foreign = _oauth_social_app_manage_response(
            company,
            app,
            exclude_client_pk=mapping.pk if mapping is not None else None,
        )
        if foreign:
            return foreign
        if not mapping:
            return Response(
                {'error': 'This SocialApp is not mapped to the current company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        serializer = ShellUIAdminOAuthSocialAppUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        if 'client_id' in validated:
            new_client_id = str(validated['client_id']).strip()
            if new_client_id and new_client_id != str(app.client_id).strip():
                if SocialApp.objects.filter(client_id=new_client_id).exclude(pk=app.pk).exists():
                    return Response(
                        {'error_code': 'oauth_app_client_id_taken'},
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                app.client_id = new_client_id
        if 'client_secret' in validated:
            app.secret = str(validated['client_secret']).strip()
        entry = resolve_catalog_slug(social_app_catalog_slug(app))
        settings_data = app.settings if isinstance(app.settings, dict) else {}
        settings_data = dict(settings_data)
        if entry is not None and entry.allauth_id == 'saml' and 'extra_settings' in validated:
            from apps.authapi.saml.settings_merge import merge_saml_social_settings

            merged, settings_err = merge_saml_social_settings(
                entry,
                validated,
                existing=settings_data,
                company_id=company.id,
            )
            if settings_err:
                err_code = settings_err if str(settings_err).startswith('error_code:') else None
                body = {'error_code': err_code.split(':', 1)[1]} if err_code else {'error': settings_err}
                return Response(body, status=status.HTTP_400_BAD_REQUEST)
            from apps.companies.saml_entity_uniqueness import find_cross_company_saml_entity_id_conflict

            idp_block = merged.get('idp') if isinstance(merged.get('idp'), dict) else {}
            entity_for_uniq = str(idp_block.get('entity_id') or '').strip()
            conflict_app = find_cross_company_saml_entity_id_conflict(
                entity_for_uniq,
                company_id=company.id,
                exclude_social_app_id=app.pk,
            )
            if conflict_app is not None:
                return Response({'error_code': 'saml_idp_entity_id_in_use'}, status=status.HTTP_400_BAD_REQUEST)
            settings_data = merged
        elif entry is not None and ('tenant' in validated or 'extra_settings' in validated):
            merged, settings_err, settings_code = _merge_social_app_settings(
                entry,
                validated,
                existing=settings_data,
            )
            if settings_err:
                return Response(
                    {'error': settings_err, 'error_code': settings_code},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            settings_data = merged
        elif 'tenant' in validated:
            tenant = str(validated['tenant']).strip()
            if tenant:
                settings_data['tenant'] = tenant
            else:
                settings_data.pop('tenant', None)
        app.settings = settings_data
        duplicate = find_duplicate_for_social_app(
            company.id,
            app,
            exclude_company_oauth_client_id=mapping.id,
        )
        if duplicate is not None:
            return _oauth_duplicate_provider_response(duplicate.social_app_id)
        app.save()
        mapping.save()
        app.refresh_from_db()
        mapping.refresh_from_db()
        return Response(_oauth_social_app_payload(company, app, request=request))

    def delete(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            app = SocialApp.objects.get(pk=pk)
        except SocialApp.DoesNotExist:
            return Response({'error': 'SocialApp not found.'}, status=status.HTTP_404_NOT_FOUND)
        mapping = CompanyOAuthClient.objects.filter(company=company, social_app=app).first()
        foreign = _oauth_social_app_manage_response(
            company,
            app,
            exclude_client_pk=mapping.pk if mapping is not None else None,
        )
        if foreign:
            return foreign
        if not mapping:
            return Response(
                {'error': 'This SocialApp is not mapped to the current company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        blocked = _login_lockout_response(company, removed_client_ids=(mapping.pk,))
        if blocked:
            return blocked
        app.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
