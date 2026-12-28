"""JWT lifetimes, signing keys, JWKS, personal access tokens, and app tokens."""

import os
from datetime import timedelta

from django.core.exceptions import ImproperlyConfigured

from apps.authapi.jwks import read_jwt_env, resolve_jwt_configuration
from config.settings.core import DEBUG, SECRET_KEY
from config.settings.env import _env_bool, _env_duration

JWT_ACCESS_TOKEN_LIFETIME = _env_duration('JWT_ACCESS_TOKEN_LIFETIME', timedelta(minutes=5))
JWT_REFRESH_TOKEN_LIFETIME = _env_duration('JWT_REFRESH_TOKEN_LIFETIME', timedelta(days=7))

JWT_ISSUER = os.getenv('JWT_ISSUER', '').strip() or None
JWT_AUDIENCE = os.getenv('JWT_AUDIENCE', '').strip() or None

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': JWT_ACCESS_TOKEN_LIFETIME,
    'REFRESH_TOKEN_LIFETIME': JWT_REFRESH_TOKEN_LIFETIME,
    'ISSUER': JWT_ISSUER,
    'AUDIENCE': JWT_AUDIENCE,
}

_jwt_env = read_jwt_env()
_jwt_config = resolve_jwt_configuration(
    secret_key=SECRET_KEY,
    debug=DEBUG,
    **_jwt_env,
)
JWT_ALGORITHM = _jwt_config['algorithm']
JWT_ACTIVE_KEY_ID = _jwt_config['active_key_id']
JWT_SIGNING_KEY = _jwt_config['signing_key_obj']
JWT_PREVIOUS_VERIFYING_KEYS = _jwt_config['previous_verifying_keys']
JWT_NEXT_VERIFYING_KEYS = _jwt_config['next_verifying_keys']
JWT_ACCEPT_HS256_LEGACY = _jwt_config['accept_hs256_legacy']
JWKS_ENABLED = _jwt_config['jwks_enabled']
JWT_REQUIRES_RS256 = _jwt_config['requires_rs256']

SIMPLE_JWT.update(
    {
        'ALGORITHM': JWT_ALGORITHM,
        'SIGNING_KEY': _jwt_config['signing_key'],
        'VERIFYING_KEY': _jwt_config['verifying_key'],
    }
)

# Personal access tokens (PAT): JWT access token lifetime when creating a PAT (see views._issue_personal_access_token).
PERSONAL_ACCESS_TOKEN_LIFETIME = _env_duration('PERSONAL_ACCESS_TOKEN_LIFETIME', timedelta(days=30))

# Supabase-ready claims (docs/supabase.md). ``role`` is "authenticated" or empty, nothing else.
JWT_ROLE_CLAIM = os.getenv('JWT_ROLE_CLAIM', 'authenticated').strip()
if JWT_ROLE_CLAIM not in {'authenticated', ''}:
    raise ImproperlyConfigured('JWT_ROLE_CLAIM must be "authenticated" or empty.')
# true leaves ``role`` off shell session tokens. App tokens and PATs keep it.
JWT_ROLE_ON_SESSION_TOKENS_DISABLED = _env_bool('JWT_ROLE_ON_SESSION_TOKENS_DISABLED', False)

# Per-app tokens (POST /api/v1/app-token). Lifetime is capped at 15 minutes. The default follows
# JWT_ACCESS_TOKEN_LIFETIME, cut to 15 minutes; an explicit value above 15 minutes fails at startup.
APP_TOKENS_ENABLED = _env_bool('APP_TOKENS_ENABLED', True)
APP_TOKEN_LIFETIME = _env_duration('APP_TOKEN_LIFETIME', min(JWT_ACCESS_TOKEN_LIFETIME, timedelta(minutes=15)))
if APP_TOKEN_LIFETIME > timedelta(minutes=15) or APP_TOKEN_LIFETIME <= timedelta(0):
    raise ImproperlyConfigured('APP_TOKEN_LIFETIME must be more than 0 and at most 15 minutes.')

# /.well-known/openid-configuration on region and standalone. Global always serves it.
OIDC_DISCOVERY_ENABLED = _env_bool('OIDC_DISCOVERY_ENABLED', True)

# Optional MaxMind GeoLite2/GeoIP2 City database (.mmdb) for login audit country/city.
# Install: uv add geoip2  — then set path to your .mmdb file.
SHELLUI_GEOIP_DATABASE_PATH = os.getenv('SHELLUI_GEOIP_DATABASE_PATH', '')
