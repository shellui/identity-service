"""Auth capability settings for the Shellui client."""

from drf_spectacular.utils import (
    OpenApiParameter,
    OpenApiResponse,
    extend_schema,
    extend_schema_view,
)
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from ..throttling import rate_limit

from .access import (
    _authenticate_bearer_user,
    _required_company_from_request,
)
from .oauth_client_lookup import _company_oauth_clients


@extend_schema_view(
    get=extend_schema(
        tags=['auth-session'],
        summary='Get Shellui auth capabilities',
        description=(
            'Return authentication capabilities for the Shellui client, including enabled OAuth '
            'providers, feature flags used by the login UI, and logout_url for the identity browser session.'
        ),
        auth=[],
        parameters=[
            OpenApiParameter(
                name='company_id',
                type=int,
                location=OpenApiParameter.QUERY,
                required=False,
                description='Company id used to resolve enabled OAuth clients/settings. Optional when JWT includes company_id.',
            ),
        ],
        responses={
            200: OpenApiResponse(
                description='Capabilities payload with methods, oauthProviders, and feature flags',
            ),
        },
    ),
)
@rate_limit('auth_settings')
class ShellUIAuthSettingsView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        company, company_err = _required_company_from_request(request)
        if company_err:
            return company_err
        from apps.authapi.identity_session import identity_logout_url
        from apps.authapi.magic_link import magic_link_enabled_for_company

        clients = _company_oauth_clients(company)
        providers = sorted({str(row.social_app.provider).lower() for row in clients})
        magic_on = magic_link_enabled_for_company(company)
        methods: list[str] = []
        if magic_on:
            methods.append('magic_link')
        if providers:
            methods.append('oauth')
        payload = {
            'methods': methods,
            'oauthProviders': providers,
            'enable_oauth': bool(providers),
            'enable_magic_link': magic_on,
            'logout_url': identity_logout_url(request),
        }
        actor = _authenticate_bearer_user(request)
        if actor is not None and company.members.filter(pk=actor.pk).exists():
            payload['oauthClients'] = [
                {
                    'id': row.id,
                    'provider': row.social_app.provider,
                    'label': row.social_app.name,
                }
                for row in clients
            ]
            payload['external'] = {provider: True for provider in providers}
        return Response(payload)
