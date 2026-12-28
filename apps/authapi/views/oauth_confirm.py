"""Browser OAuth confirmation step."""

from urllib.parse import urlencode

from django.http import HttpResponseRedirect
from django.urls import reverse
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect

from drf_spectacular.utils import (
    OpenApiResponse,
    extend_schema,
    extend_schema_view,
)
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.companies.access import (
    JoinDecision,
    is_company_access_enabled,
)
from apps.companies.models import Company
from apps.companies.redirect_allowlist import validate_redirect_to_for_company

from ..browser_oauth import confirm_error_code
from ..oauth_confirm import parse_oauth_confirm_token
from ..serializers import ShellUIOpenAPISerializer
from ..signin_error import request_wants_html, signin_error_response
from ..throttling import rate_limit

from .common import User
from .oauth_http import _join_denied_response
from .oauth_client_lookup import _enabled_oauth_providers
from .oauth_browser_helpers import (
    _finalize_shellui_oauth_login,
    _render_oauth_confirm_page,
)


def _confirm_failure(
    request,
    message: str,
    *,
    error_code: str,
    status_code: int = status.HTTP_400_BAD_REQUEST,
    company: Company | None = None,
    redirect_to: str | None = None,
):
    """JSON for API clients. The unbranded HTML page for a browser."""
    if not request_wants_html(request):
        return Response({'error': message}, status=status_code)
    return signin_error_response(
        request,
        message=message,
        error_code=error_code,
        status_code=status_code,
        company=company,
        redirect_to=redirect_to,
        json_body={'error': message},
    )


@extend_schema_view(
    get=extend_schema(
        tags=['auth-social'],
        summary='Confirm OAuth sign-in in the browser',
        responses={
            200: OpenApiResponse(description='HTML confirmation page'),
            400: OpenApiResponse(description='Invalid confirmation token or action'),
            404: OpenApiResponse(description='Company not found'),
        },
        auth=[],
    ),
    post=extend_schema(
        tags=['auth-social'],
        summary='Complete OAuth sign-in after confirmation',
        responses={
            302: OpenApiResponse(description='Redirect with tokens in URL fragment'),
            400: OpenApiResponse(description='Invalid confirmation'),
        },
        auth=[],
    ),
)
@rate_limit('oauth')
@method_decorator(csrf_protect, name='dispatch')
class ShellUIOAuthConfirmView(APIView):
    """Browser confirmation step after provider OAuth, before JWT fragment redirect."""

    permission_classes = [AllowAny]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        if str(request.GET.get('action', '')).strip().lower() != 'switch':
            return _confirm_failure(
                request,
                'Invalid action.',
                error_code='oauth_confirm_missing',
            )
        payload, err = parse_oauth_confirm_token(request.GET.get('confirm_token'))
        if err or not payload:
            message = err or 'Invalid confirmation.'
            return _confirm_failure(
                request,
                message,
                error_code=confirm_error_code(message, missing=not request.GET.get('confirm_token')),
            )
        try:
            company = Company.objects.get(pk=int(payload['company_id']))
        except Company.DoesNotExist:
            return _confirm_failure(
                request,
                'Company not found.',
                error_code='callback_company',
                status_code=status.HTTP_404_NOT_FOUND,
            )
        provider = payload['provider']
        company_oauth_client_id = payload.get('company_oauth_client_id')
        redirect_to, rerr = validate_redirect_to_for_company(
            company=company,
            request=request,
            redirect_to_raw=payload['redirect_to'],
        )
        if rerr or not redirect_to:
            return _confirm_failure(
                request,
                rerr or 'Invalid redirect.',
                error_code='redirect_not_allowed',
                company=company,
            )
        company_oauth_client_id = payload.get('company_oauth_client_id')
        if provider not in _enabled_oauth_providers(company):
            return _confirm_failure(
                request,
                'Provider not enabled.',
                error_code='provider_disabled',
                company=company,
                redirect_to=redirect_to,
            )
        authorize_params = {
            'provider': provider,
            'company_id': str(company.id),
            'redirect_to': redirect_to,
            'switch_account': '1',
        }
        if company_oauth_client_id:
            authorize_params['company_oauth_client_id'] = str(company_oauth_client_id)
        client_tz = payload.get('client_timezone')
        if client_tz:
            authorize_params['client_timezone'] = client_tz
        client_dev = payload.get('client_device_id')
        if client_dev:
            authorize_params['client_device_id'] = client_dev
        if payload.get('code_challenge'):
            authorize_params['code_challenge'] = payload['code_challenge']
            authorize_params['code_challenge_method'] = 'S256'
        authorize_path = f"{reverse('shellui-authorize')}?{urlencode(authorize_params)}"
        return HttpResponseRedirect(request.build_absolute_uri(authorize_path))

    def post(self, request):
        payload, err = parse_oauth_confirm_token(request.POST.get('confirm_token'))
        if err or not payload:
            message = err or 'Invalid confirmation.'
            return _confirm_failure(
                request,
                message,
                error_code=confirm_error_code(message, missing=not request.POST.get('confirm_token')),
            )
        try:
            user = User.objects.get(pk=int(payload['user_id']))
            company = Company.objects.get(pk=int(payload['company_id']))
        except User.DoesNotExist:
            return _confirm_failure(
                request,
                'User not found.',
                error_code='oauth_confirm_invalid',
                status_code=status.HTTP_404_NOT_FOUND,
            )
        except Company.DoesNotExist:
            return _confirm_failure(
                request,
                'Company not found.',
                error_code='callback_company',
                status_code=status.HTTP_404_NOT_FOUND,
            )

        provider = payload['provider']
        redirect_to, rerr = validate_redirect_to_for_company(
            company=company,
            request=request,
            redirect_to_raw=payload['redirect_to'],
        )
        if rerr or not redirect_to:
            return _render_oauth_confirm_page(
                request,
                user=user,
                company=company,
                provider=payload['provider'],
                redirect_to=payload['redirect_to'],
                avatar_url=payload.get('avatar_url'),
                company_oauth_client_id=payload.get('company_oauth_client_id'),
                client_tz=payload.get('client_timezone') or '',
                client_dev=payload.get('client_device_id'),
                error_message=rerr or 'Invalid redirect.',
                token_delivery=payload.get('token_delivery'),
                code_challenge=payload.get('code_challenge'),
            )

        if not is_company_access_enabled(company, user):
            return _join_denied_response(
                decision=JoinDecision(
                    allowed=False,
                    error_code='access_denied',
                    message='Access denied for this company.',
                ),
                redirect_to=redirect_to,
                request=request,
            )

        return _finalize_shellui_oauth_login(
            request,
            user=user,
            company=company,
            provider=provider,
            redirect_to=redirect_to,
            avatar_url=payload.get('avatar_url'),
            client_tz=payload.get('client_timezone') or '',
            client_dev=payload.get('client_device_id'),
            token_delivery=payload.get('token_delivery'),
            code_challenge=payload.get('code_challenge'),
        )
