"""OpenID Provider, region relying party, admin SSO, and provisioning."""

import os

from django.core.exceptions import ImproperlyConfigured
from shellui_django.admin_sso.conf import admin_sso_from_env

from apps.federation.parsing import (
    parse_jwks,
    parse_oidc_clients,
    parse_origin_list,
    parse_region_internal_urls,
)
from config.settings.core import DEBUG, SHELLUI_INSTANCE_ROLE
from config.settings.env import _env_float

# OpenID Provider clients (role global). JSON list of client_id, client_secret, redirect_uris,
# and optional backchannel_logout_uri. Empty leaves the provider with no relying parties.
OIDC_CLIENTS = parse_oidc_clients(os.getenv('OIDC_CLIENTS', ''), allow_http=DEBUG)
OIDC_CORS_ALLOWED_ORIGINS = parse_origin_list(os.getenv('OIDC_CORS_ALLOWED_ORIGINS', ''))
OIDC_SESSION_TTL_SECONDS = int(os.getenv('OIDC_SESSION_TTL_SECONDS', str(12 * 60 * 60)) or str(12 * 60 * 60))
OIDC_CODE_TTL_SECONDS = int(os.getenv('OIDC_CODE_TTL_SECONDS', '60') or '60')
OIDC_ID_TOKEN_TTL_SECONDS = int(os.getenv('OIDC_ID_TOKEN_TTL_SECONDS', '300') or '300')
OIDC_BACKCHANNEL_TIMEOUT_SECONDS = _env_float('OIDC_BACKCHANNEL_TIMEOUT_SECONDS', 3.0)
# public=internal origins. Back-channel logout rewrites a mapped public origin before the POST.
GLOBAL_REGION_INTERNAL_URLS = parse_region_internal_urls(os.getenv('GLOBAL_REGION_INTERNAL_URLS', ''))

# Relying party (role region): one upstream provider, pinned keys, not a per-company OAuth app.
GLOBAL_ISSUER_URL = (os.getenv('GLOBAL_ISSUER_URL', '') or '').strip().rstrip('/')
GLOBAL_ISSUER_INTERNAL_URL = (os.getenv('GLOBAL_ISSUER_INTERNAL_URL', '') or '').strip().rstrip('/')
GLOBAL_OAUTH_BASE_URL = GLOBAL_ISSUER_INTERNAL_URL or GLOBAL_ISSUER_URL
GLOBAL_JWKS = parse_jwks(os.getenv('GLOBAL_JWKS', ''))
GLOBAL_CLIENT_ID = (os.getenv('GLOBAL_CLIENT_ID', '') or '').strip()
GLOBAL_CLIENT_SECRET = os.getenv('GLOBAL_CLIENT_SECRET', '') or ''
GLOBAL_REDIRECT_URI = (os.getenv('GLOBAL_REDIRECT_URI', '') or '').strip()
# Token exchange (RFC 8693, role region): `aud` of global access tokens (the global JWT_AUDIENCE).
# Unset leaves the exchange answering 404. Browser shells must be in OIDC_CORS_ALLOWED_ORIGINS.
GLOBAL_ACCESS_TOKEN_AUDIENCE = (os.getenv('GLOBAL_ACCESS_TOKEN_AUDIENCE', '') or '').strip()
# Agent token exchange (RFC 8693, role region): `aud` of global MCP agent access tokens.
GLOBAL_AGENT_ACCESS_TOKEN_AUDIENCE = (os.getenv('GLOBAL_AGENT_ACCESS_TOKEN_AUDIENCE', '') or '').strip()
# Primary agent issuer. Empty values fall back to GLOBAL_ISSUER_URL / GLOBAL_JWKS.
# User token exchange does not read these. An empty GLOBAL_AGENT_JWKS is {"keys": []}
# and must not raise. Dev and production point this pair at ai-service global.
GLOBAL_AGENT_ISSUER_URL = (os.getenv('GLOBAL_AGENT_ISSUER_URL', '') or '').strip().rstrip('/')
GLOBAL_AGENT_JWKS = parse_jwks(os.getenv('GLOBAL_AGENT_JWKS', ''), label='GLOBAL_AGENT_JWKS')
# Previous agent issuer (saas-service) during migration. Empty issuer or empty JWKS
# adds nobody and does not raise. This pair does not fall back to GLOBAL_ISSUER_URL.
GLOBAL_AGENT_LEGACY_ISSUER_URL = (os.getenv('GLOBAL_AGENT_LEGACY_ISSUER_URL', '') or '').strip().rstrip('/')
GLOBAL_AGENT_LEGACY_JWKS = parse_jwks(os.getenv('GLOBAL_AGENT_LEGACY_JWKS', ''), label='GLOBAL_AGENT_LEGACY_JWKS')

# Django admin sign-in (role region only): "Connect with Shellui" on the global identity, and nothing
# else. ``ADMIN_SSO_CLIENT_ID`` turns it on and password sign-in on /admin/ off. The issuer and the
# pinned keys are GLOBAL_ISSUER_URL and GLOBAL_JWKS. Only an account that is staff on global gets in.
ADMIN_SSO_CLIENT_ID = (os.getenv('ADMIN_SSO_CLIENT_ID', '') or '').strip()
if ADMIN_SSO_CLIENT_ID and SHELLUI_INSTANCE_ROLE != 'region':
    raise ImproperlyConfigured('ADMIN_SSO_CLIENT_ID is only for SHELLUI_INSTANCE_ROLE=region.')
SHELLUI_ADMIN_SSO = admin_sso_from_env(
    {
        'ADMIN_SSO_CLIENT_ID': ADMIN_SSO_CLIENT_ID,
        'ADMIN_SSO_CLIENT_SECRET': os.getenv('ADMIN_SSO_CLIENT_SECRET', ''),
        'ADMIN_SSO_REDIRECT_URI': os.getenv('ADMIN_SSO_REDIRECT_URI', ''),
        'ADMIN_SSO_ISSUER': GLOBAL_ISSUER_URL,
        # The code exchange is server to server, so it takes the internal base when there is one.
        'ADMIN_SSO_TOKEN_BASE_URL': GLOBAL_OAUTH_BASE_URL,
    },
    debug=DEBUG,
)
if SHELLUI_ADMIN_SSO['enabled']:
    SHELLUI_ADMIN_SSO['jwks'] = GLOBAL_JWKS
# Staff removed on global keeps an open admin session until it ends: no back-channel logout reaches here yet.
ADMIN_SSO_SESSION_AGE = 3600

# Regional provisioning API (role region). The dashboard (saas-service) signs each call with its
# provisioning key; pin the public key here. Unset key or issuer leaves the API answering 404.
PROVISIONING_PUBLIC_KEY = (os.getenv('PROVISIONING_PUBLIC_KEY', '') or '').strip().replace('\\n', '\n')
PROVISIONING_KEY_ID = (os.getenv('PROVISIONING_KEY_ID', '') or '').strip()
PROVISIONING_ISSUER = (os.getenv('PROVISIONING_ISSUER', '') or '').strip()
# Defaults to the host of JWT_ISSUER, which is what saas-service sends (for example id.eu.shellui.com).
PROVISIONING_AUDIENCE = (os.getenv('PROVISIONING_AUDIENCE', '') or '').strip()
# Origins added to the redirect allowlist of every provisioned company (the regional admin).
PROVISIONING_DEFAULT_REDIRECTS = parse_origin_list(os.getenv('PROVISIONING_DEFAULT_REDIRECTS', ''))


def _parse_invitation_company_ids(raw: str) -> frozenset[int]:
    """Comma-separated company ids. Empty means no extra companies accept silent invitations."""
    ids: set[int] = set()
    for part in (raw or '').split(','):
        item = part.strip()
        if not item:
            continue
        if not item.isascii() or not item.isdigit():
            raise ImproperlyConfigured(
                'PROVISIONING_INVITATION_COMPANY_IDS must be a comma-separated list of company ids.'
            )
        ids.add(int(item))
    return frozenset(ids)


# Companies that accept silent invitations without a ProvisionedCompany row (the global
# dashboard company, for example). Empty leaves that path off.
PROVISIONING_INVITATION_COMPANY_IDS = _parse_invitation_company_ids(
    os.getenv('PROVISIONING_INVITATION_COMPANY_IDS', '') or ''
)
