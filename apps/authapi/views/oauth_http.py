"""Browser OAuth error bounce and join-denied responses."""

from django.http import (
    HttpResponseRedirect,
    JsonResponse,
)

from rest_framework import status

from apps.authapi.signin_error import signin_error_response
from apps.companies.models import Company
from apps.companies.redirect_allowlist import (
    append_oauth_error_params,
    loopback_client_bounce_url_for_oauth_error,
)

from ..desktop_return import client_redirect_response

_OAUTH_SIGNIN_FAILED_DETAIL = 'OAuth sign-in failed. Try again or contact your administrator.'

_OAUTH_SIGNIN_FAILED_REASON = 'oauth_signin_failed'


def _company_for_signin_error(request, company: Company | None) -> Company | None:
    """Company already loaded, or the company_id on a browser sign-in URL."""
    if company is not None:
        return company
    raw = request.GET.get('company_id')
    if raw in (None, '') and hasattr(request, 'POST'):
        raw = request.POST.get('company_id')
    if raw in (None, ''):
        return None
    try:
        return Company.objects.filter(pk=int(raw)).first()
    except (TypeError, ValueError):
        return None


def _shellui_oauth_bounce_or_json(
    request,
    *,
    message: str,
    status_code: int = status.HTTP_400_BAD_REQUEST,
    error_code: str = 'oauth_authorize_failed',
    redirect_to_raw: str | None = None,
    company: Company | None = None,
):
    """
    Loopback targets bounce back to the shell. A browser gets an HTML error page.
    API clients (Accept: application/json) still get JSON. The page has a desktop
    return link only when the redirect scheme is registered for the company.
    """
    raw = redirect_to_raw if redirect_to_raw is not None else request.GET.get('redirect_to')
    bounce = loopback_client_bounce_url_for_oauth_error(
        request,
        raw,
        message,
        error_code=error_code,
    )
    if bounce:
        return HttpResponseRedirect(bounce)
    return signin_error_response(
        request,
        message=message,
        error_code=error_code,
        status_code=status_code,
        company=_company_for_signin_error(request, company),
        redirect_to=raw,
    )


def _join_denied_response(
    *,
    decision,
    redirect_to: str | None = None,
    request=None,
):
    """Return a browser redirect (when possible) or JSON 403 for blocked company joins."""
    code = decision.error_code or 'access_pending'
    message = decision.message or 'Access denied.'
    if redirect_to:
        location = append_oauth_error_params(redirect_to, message, code)
        if request is not None:
            return client_redirect_response(request, location, succeeded=False)
        return HttpResponseRedirect(location)
    return JsonResponse({'error': message, 'error_code': code}, status=status.HTTP_403_FORBIDDEN)
