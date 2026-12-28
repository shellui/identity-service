"""Cache-backed rate limiting for abuse-prone auth endpoints."""

from __future__ import annotations

from functools import wraps
from typing import TYPE_CHECKING, Callable, TypeVar

from django.conf import settings
from django.core.cache import cache
from rest_framework import status
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response

from .login_audit import client_ip_rate_limit_key, get_client_ip

if TYPE_CHECKING:
    from django.http import HttpRequest

ViewT = TypeVar('ViewT')

_RATE_LIMITED_BODY = {
    'error': 'Too many requests. Please try again later.',
    'error_code': 'rate_limited',
}


def _rate_limit_settings(scope: str) -> tuple[int, int]:
    """Return (limit, window_seconds) for a named scope."""
    defaults = getattr(settings, 'AUTH_RATE_LIMITS', {})
    spec = defaults.get(scope) or defaults.get('default') or {'limit': 60, 'window': 60}
    return int(spec['limit']), int(spec['window'])


def _cache_key(scope: str, identity: str) -> str:
    return f'auth_rate:{scope}:{identity}'


def check_rate_limit(
    request: HttpRequest,
    *,
    scope: str,
    identity: str | None = None,
    limit: int | None = None,
    window: int | None = None,
) -> Response | None:
    """
    Increment a sliding counter for ``scope`` + ``identity``.

    Returns a 429 Response when the limit is exceeded, otherwise None.
    """
    if not getattr(settings, 'AUTH_RATE_LIMIT_ENABLED', True):
        return None

    resolved_limit, resolved_window = _rate_limit_settings(scope)
    if limit is not None:
        resolved_limit = limit
    if window is not None:
        resolved_window = window

    key_identity = identity or client_ip_rate_limit_key(get_client_ip(request))
    cache_key = _cache_key(scope, key_identity)
    try:
        count = cache.incr(cache_key)
    except ValueError:
        cache.add(cache_key, 1, timeout=resolved_window)
        count = 1

    if count > resolved_limit:
        retry_after = resolved_window
        return Response(
            dict(_RATE_LIMITED_BODY),
            status=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={'Retry-After': str(retry_after)},
        )
    return None


def _rate_limited_response(request: HttpRequest, limited: Response, renderer_context: dict):
    """JSON for API clients. HTML for a browser on a sign-in route."""
    from apps.authapi.browser_oauth import (
        company_from_browser_request,
        is_browser_oauth_html_request,
        redirect_from_browser_request,
    )
    from apps.authapi.signin_error import signin_error_response

    retry_after = limited.get('Retry-After') or limited.headers.get('Retry-After')
    if is_browser_oauth_html_request(request):
        html = signin_error_response(
            request,
            message=_RATE_LIMITED_BODY['error'],
            error_code='rate_limited',
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            company=company_from_browser_request(request),
            redirect_to=redirect_from_browser_request(request),
            json_body=dict(_RATE_LIMITED_BODY),
        )
        if retry_after:
            html['Retry-After'] = str(retry_after)
        return html
    renderer = JSONRenderer()
    limited.accepted_renderer = renderer
    limited.accepted_media_type = 'application/json'
    limited.renderer_context = renderer_context
    return limited


def rate_limit(scope: str, *, identity: Callable[[HttpRequest], str | None] | None = None):
    """
    Decorator for DRF APIView.dispatch that enforces a rate limit before handling.

    ``identity`` may derive a bucket key (defaults to client IP from login_audit).
    """

    def decorator(cls: type[ViewT]) -> type[ViewT]:
        original_dispatch = cls.dispatch

        @wraps(original_dispatch)
        def dispatch(self, request, *args, **kwargs):
            bucket = identity(request) if identity is not None else None
            limited = check_rate_limit(request, scope=scope, identity=bucket)
            if limited is not None:
                return _rate_limited_response(request, limited, self.get_renderer_context())
            return original_dispatch(self, request, *args, **kwargs)

        cls.dispatch = dispatch
        return cls

    return decorator
