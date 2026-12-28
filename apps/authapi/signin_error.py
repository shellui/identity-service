"""HTML sign-in error pages for a person in the browser.

API clients that send ``Accept: application/json`` still receive JSON.
The page never includes a token, an auth code, or a sign-in URL.
A **Back to the app** link is added only when the request already has a
redirect that the company allowlist accepts: a registered desktop scheme,
or an ``http`` / ``https`` URL on an allowed origin.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import render
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response

from apps.authapi.desktop_return import desktop_return_language
from apps.authapi.signin_error_copy import COPY as _COPY
from apps.companies.models import Company
from apps.companies.redirect_allowlist import (
    append_oauth_error_params,
    desktop_error_deep_link,
    is_custom_scheme_redirect,
    normalize_client_redirect_url,
    redirect_url_allowed_for_company,
)


def _accept_q(accept: str, media: str) -> float:
    for part in accept.split(','):
        bits = [bit.strip() for bit in part.split(';') if bit.strip()]
        if not bits or bits[0] != media:
            continue
        quality = 1.0
        for param in bits[1:]:
            if param.startswith('q='):
                try:
                    quality = float(param[2:])
                except ValueError:
                    quality = 0.0
        return quality
    return 0.0


def request_wants_html(request: HttpRequest) -> bool:
    """True when the client prefers an HTML page over JSON.

    Browsers send ``text/html``. API clients send ``application/json`` or no
    HTML type, and those requests keep the JSON body.
    """
    accept = (request.META.get('HTTP_ACCEPT') or '').lower()
    if 'text/html' not in accept:
        return False
    if 'application/json' not in accept:
        return True
    return _accept_q(accept, 'text/html') >= _accept_q(accept, 'application/json')


def _validated_redirect(
    request: HttpRequest,
    company: Company | None,
    redirect_to: str | None,
) -> str | None:
    if company is None or not (redirect_to or '').strip():
        return None
    normalized, err = normalize_client_redirect_url(request, redirect_to or '')
    if err or not normalized:
        return None
    parsed = urlsplit(normalized)
    if parsed.username or parsed.password or '@' in (parsed.netloc or ''):
        return None
    if not redirect_url_allowed_for_company(company, normalized, request):
        return None
    return normalized


def safe_desktop_error_url(
    request: HttpRequest,
    company: Company | None,
    redirect_to: str | None,
    error_code: str,
) -> str | None:
    """Deep link with ``error``, or None when the scheme is not registered."""
    normalized = _validated_redirect(request, company, redirect_to)
    if not normalized or not is_custom_scheme_redirect(normalized):
        return None
    return desktop_error_deep_link(normalized, error_code)


def safe_web_error_url(
    request: HttpRequest,
    company: Company | None,
    redirect_to: str | None,
    error_code: str,
) -> str | None:
    """Allowlisted ``http`` / ``https`` return URL, or None when it is not safe."""
    normalized = _validated_redirect(request, company, redirect_to)
    if not normalized:
        return None
    scheme = urlsplit(normalized).scheme
    if scheme not in ('http', 'https'):
        return None
    return append_oauth_error_params(normalized, '', error_code)


def safe_back_to_app_url(
    request: HttpRequest,
    company: Company | None,
    redirect_to: str | None,
    error_code: str,
) -> str | None:
    """Desktop deep link or allowlisted web return URL. Never an open redirect."""
    desktop = safe_desktop_error_url(request, company, redirect_to, error_code)
    if desktop:
        return desktop
    return safe_web_error_url(request, company, redirect_to, error_code)


def signin_error_response(
    request: HttpRequest,
    *,
    message: str,
    error_code: str,
    status_code: int = 400,
    company: Company | None = None,
    redirect_to: str | None = None,
    json_body: dict | None = None,
) -> HttpResponse:
    """JSON for API clients. An HTML page for a browser."""
    if not request_wants_html(request):
        body = json_body if json_body is not None else {'error': message, 'error_code': error_code}
        if json_body is not None:
            return JsonResponse(body, status=status_code)
        # Django views (SAML ACS finish) render this outside an APIView, which
        # only works once a renderer is set. APIView overwrites it afterwards.
        response = Response(body, status=status_code)
        response.accepted_renderer = JSONRenderer()
        response.accepted_media_type = 'application/json'
        response.renderer_context = {}
        return response
    lang = desktop_return_language(request)
    copy = _COPY.get(lang) or _COPY['en']
    page_message = copy['messages'].get(error_code) or copy['messages']['default']
    back_to_app_url = safe_back_to_app_url(request, company, redirect_to, error_code)
    return render(
        request,
        'authapi/signin_error.html',
        {
            'page_language': lang,
            'title': copy['title'],
            'message': page_message,
            'go_back': copy['go_back'],
            'back_to_app_label': copy['back_to_app'],
            'back_to_app_url': back_to_app_url or '',
            'noscript': copy['noscript'],
            'error_code': error_code,
        },
        status=status_code,
    )
