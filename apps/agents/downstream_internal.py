"""Mint downstream MCP access tokens for the AI service connector (RS256 delegation)."""

from __future__ import annotations

import re
import time

from django.conf import settings
from django.core.cache import cache
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView
from shellui_django.mcp.delegation import (
    DOWNSTREAM_TOKEN_REQUEST_LEEWAY_SECONDS,
    DOWNSTREAM_TOKEN_REQUEST_MAX_LIFETIME_SECONDS,
    DownstreamTokenRequestError,
    verify_downstream_token_request,
)
from shellui_django.mcp.identity_jwks import IdentityJwksError
from shellui_django.mcp.rate_limit import check_agent_rate_limit
from apps.agents.mcp_resources import normalize_mcp_resource as normalize_resource_indicator
from apps.agents.json_strict import strict_json_int_for_company_id

from apps.agents.ai_service_config import (
    ai_service_delegation_enabled,
    ai_service_issuer,
    resolve_ai_service_verification_material,
)
from apps.agents.mcp_resources import catalog_resources_by_url
from apps.agents.models import Agent
from apps.agents.mcp_resources import McpDisabled, company_allows_mcp
from apps.agents.revocation import is_agent_blocked
from apps.agents.services import service_allowed
from apps.agents.tokens import encode_access_token
from apps.authapi.throttling import check_rate_limit

_JTI_CACHE_PREFIX = 'mcp_downstream_jti:'
_GRANT_KEYS = {'action', 'exp'}
_GRANT_ACTION_RE = re.compile(r'^[A-Za-z0-9_.-]{1,128}$')


def parse_delegated_grant(raw) -> tuple[str, int] | None | bool:
    """Validate the signed ``mcp_gateway_delegated`` claim.

    Returns ``None`` when there is no claim, ``False`` when the claim is malformed or already
    expired, and ``(action, exp)`` when it is valid. Only the shape ``{action, exp}`` is accepted.
    """
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != _GRANT_KEYS:
        return False
    action = raw.get('action')
    exp = raw.get('exp')
    if not isinstance(action, str) or not _GRANT_ACTION_RE.fullmatch(action):
        return False
    if isinstance(exp, bool) or not isinstance(exp, int):
        return False
    if exp <= int(time.time()):
        return False
    return action, exp


def _bearer_token(request) -> str:
    auth = request.headers.get('Authorization') or ''
    if auth.lower().startswith('bearer '):
        return auth[7:].strip()
    return ''


def _body_field(body: dict, name: str) -> str:
    value = body.get(name)
    if value is None:
        return ''
    return str(value).strip()


def _global_downstream_rate_limited(request) -> Response | None:
    limits = getattr(settings, 'MCP_RATE_LIMITS', None) or {}
    spec = limits.get('mcp_downstream_mint') or limits.get('default') or {'limit': 120, 'window': 60}
    return check_rate_limit(
        request,
        scope='mcp_downstream_mint',
        identity='global',
        limit=int(spec['limit']),
        window=int(spec['window']),
    )


def _consume_request_jti(jti: str) -> bool:
    ttl = DOWNSTREAM_TOKEN_REQUEST_MAX_LIFETIME_SECONDS + DOWNSTREAM_TOKEN_REQUEST_LEEWAY_SECONDS + 30
    key = f'{_JTI_CACHE_PREFIX}{jti}'
    return cache.add(key, 1, timeout=ttl)


class McpDownstreamAccessTokenView(APIView):
    authentication_classes = []
    permission_classes = []

    def post(self, request):
        if not ai_service_delegation_enabled():
            return Response(status=status.HTTP_404_NOT_FOUND)
        limited = _global_downstream_rate_limited(request)
        if limited is not None:
            return limited
        raw = _bearer_token(request)
        try:
            material = resolve_ai_service_verification_material()
            claims = verify_downstream_token_request(raw, material, ai_service_issuer())
        except (DownstreamTokenRequestError, IdentityJwksError) as exc:
            message = getattr(exc, 'message', str(exc))
            code = getattr(exc, 'status', status.HTTP_401_UNAUTHORIZED)
            return Response({'error': message}, status=code)

        body = request.data if isinstance(request.data, dict) else {}
        agent_id = _body_field(body, 'agent_id') or str(claims.get('agent_id') or '').strip()
        company_raw = body.get('company_id') if body.get('company_id') is not None else claims.get('company_id')
        resource = normalize_resource_indicator(
            _body_field(body, 'resource') or str(claims.get('resource') or '')
        )

        if str(claims.get('agent_id') or '').strip() != agent_id:
            return Response({'error': 'Request body does not match delegation JWT.'}, status=status.HTTP_400_BAD_REQUEST)
        claim_company = strict_json_int_for_company_id(claims.get('company_id'))
        body_company = strict_json_int_for_company_id(company_raw)
        if claim_company is None or claim_company == 0 or body_company is None or body_company == 0:
            return Response({'error': 'Invalid company_id.'}, status=status.HTTP_400_BAD_REQUEST)
        if claim_company != body_company:
            return Response({'error': 'Request body does not match delegation JWT.'}, status=status.HTTP_400_BAD_REQUEST)
        claim_resource = normalize_resource_indicator(str(claims.get('resource') or ''))
        if claim_resource != resource:
            return Response({'error': 'Request body does not match delegation JWT.'}, status=status.HTTP_400_BAD_REQUEST)

        if check_agent_rate_limit(agent_id):
            return Response({'error': 'rate_limited'}, status=status.HTTP_429_TOO_MANY_REQUESTS)

        catalog = catalog_resources_by_url()
        if resource not in catalog:
            return Response({'error': 'Resource is not configured.'}, status=status.HTTP_403_FORBIDDEN)

        try:
            agent = Agent.objects.select_related('company').get(pk=agent_id, company_id=body_company)
        except Agent.DoesNotExist:
            return Response({'error': 'Agent not found.'}, status=status.HTTP_404_NOT_FOUND)
        from config.telemetry import tag_span

        tag_span(company_id=body_company, agent_id=agent.pk)

        if not company_allows_mcp(body_company):
            return Response({'error': 'mcp_disabled'}, status=status.HTTP_403_FORBIDDEN)
        if not agent.is_active:
            return Response({'error': 'Agent inactive.'}, status=status.HTTP_403_FORBIDDEN)
        if is_agent_blocked(agent):
            return Response({'error': 'Agent revoked.'}, status=status.HTTP_403_FORBIDDEN)

        service_id = catalog[resource]
        if not service_allowed(agent.services_allowed or [], service_id):
            return Response({'error': 'Resource not allowed for agent.'}, status=status.HTTP_403_FORBIDDEN)

        grant = parse_delegated_grant(claims.get('mcp_gateway_delegated'))
        if grant is False:
            return Response({'error': 'Invalid delegated grant.'}, status=status.HTTP_400_BAD_REQUEST)
        action, grant_exp = grant if grant else ('', None)

        jti = str(claims.get('jti') or '').strip()
        if not jti or not _consume_request_jti(jti):
            return Response({'error': 'Delegation request already used.'}, status=status.HTTP_401_UNAUTHORIZED)

        try:
            # The signed request names the tool the AI gateway already approved, so the
            # downstream /mcp server skips a second approval for that tool only. The grant
            # lives until the signed exp, capped at 60 seconds.
            access_token = encode_access_token(
                agent,
                resource=resource,
                gateway_delegated_action=action,
                gateway_delegated_exp=grant_exp,
            )
        except McpDisabled:
            return Response({'error': 'mcp_disabled'}, status=status.HTTP_403_FORBIDDEN)
        except ValueError:
            return Response({'error': 'Agent cannot issue tokens.'}, status=status.HTTP_403_FORBIDDEN)
        return Response({'access_token': access_token})
