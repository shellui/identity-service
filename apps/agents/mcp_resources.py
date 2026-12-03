"""Identity-side MCP resource catalog (from existing service URL settings).

Downstream services keep their plain ``{origin}/mcp`` resource. The ai-service gateway is
reached per company: ``{AI_SERVICE_URL}/c/<company_id>/mcp``. Agents that a user connects
through OAuth always use the per-company gateway resource, so the company comes from the
URL and never from a default.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from django.conf import settings

from apps.agents.services import list_mcp_services
from shellui_django.mcp.resources import mcp_resource_from_origin, normalize_resource_indicator

_COMPANY_PATH = re.compile(r'^/c/([1-9][0-9]{0,18})/mcp$')
_LOOPBACK_HOSTS = frozenset({'127.0.0.1', 'localhost', '::1'})
# RFC 6598 shared space (Tailscale etc.). Not `is_private` on modern Python.
_CGNAT_SHARED = ipaddress.ip_network('100.64.0.0/10')
GATEWAY_SERVICE_ID = 'ai'


def _http_dev_host_allowed(host: str | None) -> bool:
    """True for loopback names/IPs and private/CGNAT IP literals (LAN, Tailscale, etc.).

    Public hostnames over plain HTTP stay rejected — MCP resource URLs must not
    advertise cleartext origins on the public internet.
    """
    h = (host or '').lower()
    if h in _LOOPBACK_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return bool(
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip in _CGNAT_SHARED
    )


def _trusted_https_origin(raw: str | None) -> str | None:
    """Return normalized https origin (or private/loopback http) or None if not a safe base URL."""
    s = str(raw or '').strip()
    if not s or '#' in s or '?' in s:
        return None
    s = s.rstrip('/')
    try:
        parsed = urlsplit(s)
    except ValueError:
        return None
    if parsed.scheme not in ('http', 'https') or not parsed.netloc or parsed.username or parsed.password:
        return None
    host = (parsed.hostname or '').lower()
    if parsed.scheme == 'http' and not _http_dev_host_allowed(host):
        return None
    if parsed.scheme == 'https' and host in _LOOPBACK_HOSTS:
        return None
    if parsed.path not in ('', '/'):
        return None
    return f'{parsed.scheme}://{parsed.netloc}'


def global_mcp_url() -> str | None:
    """
    Optional global Shellui account MCP URL.

    ``GLOBAL_MCP_URL`` wins when it is a trusted ``.../mcp`` URL (production:
    ``https://ai.shellui.com/mcp``). Otherwise ``DASHBOARD_PUBLIC_URL`` + ``/mcp``.
    Independent of the regional gateway ``mcp_url``. Unset or invalid settings
    return None (callers show nothing).
    """
    explicit = _trusted_global_mcp_url(getattr(settings, 'GLOBAL_MCP_URL', '') or '')
    if explicit:
        return explicit
    base = _trusted_https_origin(getattr(settings, 'DASHBOARD_PUBLIC_URL', '') or '')
    if not base:
        return None
    return f'{base}/mcp'


def _trusted_global_mcp_url(raw: str | None) -> str | None:
    """A path-less origin plus ``/mcp``, or a URL whose path is exactly ``/mcp``."""
    s = str(raw or '').strip()
    if not s or '#' in s or '?' in s:
        return None
    s = s.rstrip('/')
    origin = _trusted_https_origin(s)
    if origin:
        return f'{origin}/mcp'
    try:
        parsed = urlsplit(s)
    except ValueError:
        return None
    if parsed.scheme not in ('http', 'https') or not parsed.netloc or parsed.username or parsed.password:
        return None
    if parsed.path != '/mcp':
        return None
    if parsed.scheme == 'http' and not _http_dev_host_allowed(parsed.hostname):
        return None
    if parsed.scheme == 'https' and (parsed.hostname or '').lower() in _LOOPBACK_HOSTS:
        return None
    return s


def _normalize_company_resource(raw: str | None) -> str | None:
    s = str(raw or '').strip()
    if not s or '#' in s or '?' in s:
        return None
    s = s.rstrip('/')
    try:
        parsed = urlsplit(s)
    except ValueError:
        return None
    if parsed.scheme not in ('http', 'https') or not parsed.netloc or parsed.username or parsed.password:
        return None
    if not _COMPANY_PATH.match(parsed.path):
        return None
    if parsed.scheme == 'http' and not _http_dev_host_allowed(parsed.hostname):
        return None
    return s


def normalize_mcp_resource(raw: str | None) -> str | None:
    """Canonical ``{origin}/mcp`` or ``{origin}/c/<company_id>/mcp``. None for anything else."""
    return normalize_resource_indicator(raw) or _normalize_company_resource(raw)


def resource_company_id(resource: str | None) -> int | None:
    """Company id carried by a per-company resource, else None."""
    url = _normalize_company_resource(resource)
    if not url:
        return None
    match = _COMPANY_PATH.match(urlsplit(url).path)
    return int(match.group(1)) if match else None


def _gateway_origin() -> str:
    return str(getattr(settings, 'AI_SERVICE_URL', '') or '').strip().rstrip('/')


def gateway_resource_for_company(company_id: int) -> str:
    origin = _gateway_origin()
    if not origin:
        return ''
    return _normalize_company_resource(f'{origin}/c/{int(company_id)}/mcp') or ''


def company_mcp_resource_url(company_id: int) -> str | None:
    url = gateway_resource_for_company(company_id)
    return url or None


def is_regional_gateway_resource_for_company(resource_raw: str | None, company_id: int) -> bool:
    """True when ``resource_raw`` normalizes to this region's configured AI gateway for ``company_id``."""
    expected = gateway_resource_for_company(company_id)
    if not expected:
        return False
    normalized = normalize_mcp_resource(resource_raw)
    return bool(normalized and normalized.rstrip('/') == expected.rstrip('/'))


def company_allows_mcp(company_id: int) -> bool:
    """True when the company exists and its MCP policy is on (default)."""
    from apps.companies.models import Company

    flag = Company.objects.filter(pk=int(company_id)).values_list('mcp_enabled', flat=True).first()
    return flag is True


def mcp_enabled_for_company(company_id: int) -> bool:
    """True when the regional gateway is configured and the company allows MCP."""
    return company_mcp_resource_url(company_id) is not None and company_allows_mcp(company_id)


class McpDisabled(Exception):
    """The company has MCP turned off."""


def mcp_disabled_json(*, http_status: int = 403):
    from django.http import JsonResponse

    response = JsonResponse({'error': 'mcp_disabled'}, status=http_status)
    response['Cache-Control'] = 'no-store'
    response['Pragma'] = 'no-cache'
    return response


def catalog_resources_by_url() -> dict[str, str]:
    """Map canonical plain resource URL to service id (identity, storage, …)."""
    out: dict[str, str] = {}
    for item in list_mcp_services():
        url = normalize_resource_indicator(item.get('mcp_url') or '')
        if url:
            out[url] = str(item['id'])
    issuer = mcp_resource_from_origin(getattr(settings, 'JWT_ISSUER', '') or '')
    if issuer:
        normalized = normalize_resource_indicator(issuer)
        if normalized:
            out.setdefault(normalized, 'identity')
    return out


def resolve_mcp_resource(raw: str | None) -> tuple[str, str] | tuple[None, str]:
    """Return (resource_url, service_id) or (None, error_code).

    Accepts every plain catalog resource and the per-company gateway resource on the
    configured ai-service origin.
    """
    company_url = _normalize_company_resource(raw)
    if company_url:
        origin = _gateway_origin()
        company_id = resource_company_id(company_url)
        if origin and company_id is not None and company_url == gateway_resource_for_company(company_id):
            return company_url, GATEWAY_SERVICE_ID
        return None, 'unknown_resource'
    url = normalize_resource_indicator(raw)
    if not url:
        return None, 'invalid_resource'
    service_id = catalog_resources_by_url().get(url)
    if not service_id:
        return None, 'unknown_resource'
    return url, service_id
