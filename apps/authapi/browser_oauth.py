"""Browser OAuth routes that render the unbranded sign-in error page."""

from __future__ import annotations

from django.http import HttpRequest

from apps.authapi.oauth_confirm import parse_oauth_confirm_token
from apps.authapi.signin_error import request_wants_html
from apps.companies.models import Company

_BROWSER_OAUTH_PATHS = frozenset(
    {
        '/api/v1/authorize',
        '/api/v1/oauth/callback',
        '/api/v1/oauth/confirm',
        '/api/v1/magic-link/verify',
    }
)


def is_browser_oauth_path(path: str | None) -> bool:
    """True for a person-facing OAuth, magic-link, or SAML sign-in route."""
    value = (path or '').split('?', 1)[0]
    trimmed = value.rstrip('/') or '/'
    if trimmed in _BROWSER_OAUTH_PATHS:
        return True
    if not value.startswith('/api/v1/saml/'):
        return False
    return trimmed.endswith('/login') or '/acs' in trimmed


def is_browser_oauth_html_request(request: HttpRequest) -> bool:
    """True when a browser asked a sign-in route for HTML."""
    return is_browser_oauth_path(getattr(request, 'path', None)) and request_wants_html(request)


def _request_value(request: HttpRequest, name: str) -> str:
    raw = ''
    if hasattr(request, 'GET'):
        raw = request.GET.get(name) or ''
    if not raw and hasattr(request, 'POST'):
        raw = request.POST.get(name) or ''
    return str(raw).strip()


def company_from_browser_request(request: HttpRequest) -> Company | None:
    """Company named on the request, or on a still-valid confirmation token."""
    raw = _request_value(request, 'company_id')
    if raw:
        try:
            return Company.objects.filter(pk=int(raw)).first()
        except (TypeError, ValueError):
            return None
    payload, err = parse_oauth_confirm_token(_request_value(request, 'confirm_token'))
    if err or not payload:
        return None
    try:
        return Company.objects.filter(pk=int(payload['company_id'])).first()
    except (TypeError, ValueError, KeyError):
        return None


def redirect_from_browser_request(request: HttpRequest) -> str | None:
    """``redirect_to`` on the request, or on a still-valid confirmation token."""
    raw = _request_value(request, 'redirect_to')
    if raw:
        return raw
    payload, err = parse_oauth_confirm_token(_request_value(request, 'confirm_token'))
    if err or not payload:
        return None
    redirect_to = str(payload.get('redirect_to') or '').strip()
    return redirect_to or None


def confirm_error_code(message: str | None, *, missing: bool = False) -> str:
    """Stable page code for a confirmation failure."""
    if missing:
        return 'oauth_confirm_missing'
    text = (message or '').strip().lower()
    if 'expired' in text:
        return 'oauth_confirm_expired'
    if 'missing' in text:
        return 'oauth_confirm_missing'
    return 'oauth_confirm_invalid'
