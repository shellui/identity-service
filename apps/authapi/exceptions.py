"""DRF errors that a browser OAuth route should render as HTML."""

from __future__ import annotations

from rest_framework.views import exception_handler

from apps.authapi.browser_oauth import (
    company_from_browser_request,
    is_browser_oauth_html_request,
    redirect_from_browser_request,
)
from apps.authapi.signin_error import signin_error_response


def browser_oauth_exception_handler(exc, context):
    """JSON for API clients. HTML 429 for a browser on a sign-in route."""
    response = exception_handler(exc, context)
    request = context.get('request')
    if response is None or request is None or response.status_code != 429:
        return response
    if not is_browser_oauth_html_request(request):
        return response
    html = signin_error_response(
        request,
        message='Too many requests. Please try again later.',
        error_code='rate_limited',
        status_code=429,
        company=company_from_browser_request(request),
        redirect_to=redirect_from_browser_request(request),
        json_body={'error': 'Too many requests. Please try again later.', 'error_code': 'rate_limited'},
    )
    retry_after = response.get('Retry-After')
    if retry_after:
        html['Retry-After'] = retry_after
    return html
