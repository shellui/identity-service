"""OAuth token delivery, magic links, social provider scopes, and CORS."""

import os

from django.core.exceptions import ImproperlyConfigured

from config.settings.core import SHELLUI_INSTANCE_ROLE
from config.settings.env import _env_bool, _env_str

# OAuth token delivery after login: ``code`` (one-time exchange, default) or ``fragment`` (legacy).
_oauth_delivery = _env_str('OAUTH_TOKEN_DELIVERY', 'code').lower()
if _oauth_delivery not in {'code', 'fragment'}:
    raise ImproperlyConfigured(
        'OAUTH_TOKEN_DELIVERY must be "code" or "fragment". '
        f'Got: {_oauth_delivery!r}'
    )
OAUTH_TOKEN_DELIVERY = _oauth_delivery
OAUTH_SESSION_CODE_TTL_SECONDS = int(os.getenv('OAUTH_SESSION_CODE_TTL_SECONDS', '120') or '120')

MAGIC_LINK_ENABLED = _env_bool('MAGIC_LINK_ENABLED', True)
MAGIC_LINK_TTL_SECONDS = int(os.getenv('MAGIC_LINK_TTL_SECONDS', '1800') or '1800')

# OAuth providers that skip the identity-hosted account confirmation page after callback.
# Unset env → ``google`` and ``github``. Set to empty string to require confirmation for all providers.
_skip_confirm_raw = os.getenv('OAUTH_SKIP_CONFIRM_PROVIDERS')
if _skip_confirm_raw is None:
    OAUTH_SKIP_CONFIRM_PROVIDERS = ['google', 'github']
else:
    OAUTH_SKIP_CONFIRM_PROVIDERS = [
        item.strip().lower() for item in _skip_confirm_raw.split(',') if item.strip()
    ]

# OAuth credentials live per company on SocialApp rows (via CompanyOAuthClient).
# Scopes only — used by django-allauth provider modules and the admin UI.
SOCIALACCOUNT_PROVIDERS = {
    'github': {'SCOPE': ['read:user', 'user:email']},
    'twitch': {'SCOPE': ['user:read:email']},
    'google': {'SCOPE': ['openid', 'email', 'profile']},
    'microsoft': {
        'SCOPE': ['openid', 'email', 'profile', 'User.Read'],
        'TENANT': 'common',
    },
}

# API auth is Bearer JWT (not cookies). Multi-tenant shells run on unknown domains,
# so permissive CORS is intentional when CORS_ALLOW_CREDENTIALS=false (Supabase-style).
# Token delivery stays strict via CompanyOAuthRedirect (see docs/oauth-login.md).
CORS_ALLOW_ALL_ORIGINS = _env_bool('CORS_ALLOW_ALL_ORIGINS', True)
CORS_ALLOWED_ORIGINS = [
    'http://localhost:4000',
    'http://127.0.0.1:4000',
    'http://localhost:5173',
    'http://127.0.0.1:5173',
    'http://localhost:5174',
    'http://127.0.0.1:5174',
    'http://localhost:5175',
    'http://127.0.0.1:5175',
]
if SHELLUI_INSTANCE_ROLE != 'region':
    CORS_ALLOWED_ORIGINS.append('https://admin.shellui.com')
for _origin in os.getenv('CORS_ALLOWED_ORIGINS', '').split(','):
    _origin = _origin.strip()
    if _origin and _origin not in CORS_ALLOWED_ORIGINS:
        CORS_ALLOWED_ORIGINS.append(_origin)

CORS_ALLOWED_ORIGIN_REGEXES = []
for _pattern in os.getenv('CORS_ALLOWED_ORIGIN_REGEXES', '').split(','):
    _pattern = _pattern.strip()
    if _pattern and _pattern not in CORS_ALLOWED_ORIGIN_REGEXES:
        CORS_ALLOWED_ORIGIN_REGEXES.append(_pattern)

CORS_ALLOW_CREDENTIALS = _env_bool('CORS_ALLOW_CREDENTIALS', False)

if CORS_ALLOW_ALL_ORIGINS and CORS_ALLOW_CREDENTIALS:
    raise ImproperlyConfigured(
        'CORS_ALLOW_ALL_ORIGINS=true with CORS_ALLOW_CREDENTIALS=true is unsafe — '
        'use explicit CORS_ALLOWED_ORIGINS when credentials are enabled.'
    )
