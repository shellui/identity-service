"""HTTPS, cookies, staff admin hardening, auth rate limits, and session lifetimes."""

import os
from datetime import timedelta

from django.core.exceptions import ImproperlyConfigured

from config.settings.core import DEBUG, SHELLUI_INSTANCE_ROLE
from config.settings.env import _env_bool, _env_duration, _env_int
from config.settings.jwt import JWT_REFRESH_TOKEN_LIFETIME

# HTTPS / cookie hardening (production defaults; override via env for local HTTP).
SECURE_SSL_REDIRECT = _env_bool('SECURE_SSL_REDIRECT', not DEBUG)
SECURE_HSTS_SECONDS = _env_int('SECURE_HSTS_SECONDS', 31536000 if not DEBUG else 0)
SECURE_HSTS_INCLUDE_SUBDOMAINS = _env_bool('SECURE_HSTS_INCLUDE_SUBDOMAINS', not DEBUG)
SECURE_HSTS_PRELOAD = _env_bool('SECURE_HSTS_PRELOAD', False)
SESSION_COOKIE_SECURE = _env_bool('SESSION_COOKIE_SECURE', not DEBUG)
CSRF_COOKIE_SECURE = _env_bool('CSRF_COOKIE_SECURE', not DEBUG)


def secure_cookie_name(base_name: str, *, secure: bool) -> str:
    """Use the ``__Host-`` prefix only when the cookie is Secure.

    Browsers reject ``__Host-`` cookies that are not Secure, that set Domain,
    or that use a Path other than ``/``. The prefix stops a sibling host from
    planting a parent-domain cookie with the same name.
    """
    if secure:
        return f'__Host-{base_name}'
    return base_name


def browser_cookie_name(kind: str, *, secure: bool, role: str | None = None) -> str:
    """Session and CSRF cookie names.

    Secure cookies stay ``__Host-sessionid`` and ``__Host-csrftoken`` on every role,
    because those hosts are different sites. On HTTP (local dev) a region and a
    global instance can both be ``localhost``, so the names include the role:
    ``shellui_region_sessionid`` and ``shellui_global_sessionid``.
    """
    if secure:
        return f'__Host-{kind}'
    selected = SHELLUI_INSTANCE_ROLE if role is None else role
    if selected == 'region':
        return f'shellui_region_{kind}'
    if selected == 'global':
        return f'shellui_global_{kind}'
    return kind


# Host-only cookies. Do not set SESSION_COOKIE_DOMAIN or CSRF_COOKIE_DOMAIN.
SESSION_COOKIE_NAME = browser_cookie_name('sessionid', secure=SESSION_COOKIE_SECURE)
CSRF_COOKIE_NAME = browser_cookie_name('csrftoken', secure=CSRF_COOKIE_SECURE)
SESSION_COOKIE_PATH = '/'
CSRF_COOKIE_PATH = '/'
SESSION_COOKIE_DOMAIN = None
CSRF_COOKIE_DOMAIN = None
# The CSRF token is embedded in forms ({% csrf_token %}). No script in this
# service reads the cookie, including Django admin.
CSRF_COOKIE_HTTPONLY = True

AUTH_RATE_LIMIT_ENABLED = _env_bool('AUTH_RATE_LIMIT_ENABLED', True)
# Django staff sign-in (/admin/login/). Unset follows DEBUG at process start:
# on when DEBUG is false, off when DEBUG is true. The test runner sets DEBUG
# false later and does not change this flag.
STAFF_ADMIN_LOGIN_HARDENED = _env_bool('STAFF_ADMIN_LOGIN_HARDENED', not DEBUG)
STAFF_ADMIN_LOCKOUT_FAILURES = max(1, _env_int('STAFF_ADMIN_LOCKOUT_FAILURES', 5))
STAFF_ADMIN_LOCKOUT_SECONDS = max(1, _env_int('STAFF_ADMIN_LOCKOUT_SECONDS', 900))
# Optional Fernet key for the staff TOTP secrets at rest. Unset derives a key from SECRET_KEY.
STAFF_TOTP_ENCRYPTION_KEY = os.getenv('STAFF_TOTP_ENCRYPTION_KEY', '').strip()
if STAFF_TOTP_ENCRYPTION_KEY:
    try:
        from cryptography.fernet import Fernet as _Fernet

        _Fernet(STAFF_TOTP_ENCRYPTION_KEY.encode('ascii'))
    except Exception as exc:  # noqa: BLE001
        raise ImproperlyConfigured(
            'STAFF_TOTP_ENCRYPTION_KEY must be a Fernet key. Generate one with: '
            'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
        ) from exc
AUTH_RATE_LIMITS = {
    'default': {'limit': 60, 'window': 60},
    'oauth': {'limit': _env_int('AUTH_RATE_LIMIT_OAUTH', 30), 'window': 60},
    'mcp_register': {'limit': _env_int('AUTH_RATE_LIMIT_MCP_REGISTER', 10), 'window': 3600},
    'mcp_signin': {'limit': _env_int('AUTH_RATE_LIMIT_MCP_SIGNIN', 30), 'window': 300},
    'token_refresh': {'limit': _env_int('AUTH_RATE_LIMIT_TOKEN_REFRESH', 60), 'window': 60},
    'auth_settings': {'limit': _env_int('AUTH_RATE_LIMIT_SETTINGS', 30), 'window': 60},
    'admin_login': {'limit': _env_int('AUTH_RATE_LIMIT_ADMIN_LOGIN', 10), 'window': 300},
    'pat': {'limit': _env_int('AUTH_RATE_LIMIT_PAT', 30), 'window': 60},
    'app_token': {'limit': _env_int('AUTH_RATE_LIMIT_APP_TOKEN', 120), 'window': 60},
    'magic_link': {'limit': _env_int('AUTH_RATE_LIMIT_MAGIC_LINK', 10), 'window': 60},
    'token_exchange': {'limit': _env_int('AUTH_RATE_LIMIT_TOKEN_EXCHANGE', 30), 'window': 60},
    'mcp_personal_agent': {'limit': _env_int('AUTH_RATE_LIMIT_MCP_PERSONAL_AGENT', 10), 'window': 3600},
    'mcp_device_code': {'limit': _env_int('AUTH_RATE_LIMIT_MCP_DEVICE_CODE', 30), 'window': 300},
    'mcp_device_verify': {'limit': _env_int('AUTH_RATE_LIMIT_MCP_DEVICE_VERIFY', 8), 'window': 300},
    'cli_device_code': {'limit': _env_int('AUTH_RATE_LIMIT_CLI_DEVICE_CODE', 30), 'window': 300},
    'cli_device_verify': {'limit': _env_int('AUTH_RATE_LIMIT_CLI_DEVICE_VERIFY', 8), 'window': 300},
    'invitation': {'limit': _env_int('AUTH_RATE_LIMIT_INVITATION', 30), 'window': 300},
    'navigation_overlay_write': {
        'limit': _env_int('AUTH_RATE_LIMIT_NAVIGATION_OVERLAY_WRITE', 30),
        'window': 60,
    },
}

# Identity browser session (the Django session cookie). Unset matches the refresh token.
IDENTITY_SESSION_MAX_AGE = _env_duration('IDENTITY_SESSION_MAX_AGE', JWT_REFRESH_TOKEN_LIFETIME)
SESSION_COOKIE_AGE = max(1, int(IDENTITY_SESSION_MAX_AGE.total_seconds()))

# Staff Shellui CLI refresh tokens, and staff identity browser sessions, use this cap.
# Non-staff CLI refresh tokens use JWT_REFRESH_TOKEN_LIFETIME.
# Access tokens stay on JWT_ACCESS_TOKEN_LIFETIME.
CLI_STAFF_SESSION_MAX_AGE = _env_duration('CLI_STAFF_SESSION_MAX_AGE', timedelta(hours=12))
