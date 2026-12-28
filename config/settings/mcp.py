"""MCP OAuth, device codes, approval sessions, and agent rate limits."""

from datetime import timedelta

from config.settings.env import _env_bool, _env_duration, _env_int

MCP_DYNAMIC_CLIENT_REGISTRATION = _env_bool('MCP_DYNAMIC_CLIENT_REGISTRATION', True)
MCP_ACCESS_TOKEN_LIFETIME = _env_duration('MCP_ACCESS_TOKEN_LIFETIME', timedelta(minutes=15))
MCP_REFRESH_TOKEN_LIFETIME = _env_duration('MCP_REFRESH_TOKEN_LIFETIME', timedelta(days=30))
MCP_PERSONAL_AGENT_MAX_LIFETIME_DAYS = _env_int('MCP_PERSONAL_AGENT_MAX_LIFETIME_DAYS', 90)
# RFC 8628 device codes. Short access tokens still use MCP_ACCESS_TOKEN_LIFETIME.
MCP_DEVICE_CODE_LIFETIME_SECONDS = max(60, min(_env_int('MCP_DEVICE_CODE_LIFETIME_SECONDS', 600), 1800))
MCP_DEVICE_CODE_INTERVAL_SECONDS = max(5, min(_env_int('MCP_DEVICE_CODE_INTERVAL_SECONDS', 5), 60))
MCP_AGENT_ACTIVITY_RETENTION_DAYS = _env_int('MCP_AGENT_ACTIVITY_RETENTION_DAYS', 90)
MCP_APPROVAL_SESSION_TTL_SECONDS = max(30, min(_env_int('MCP_APPROVAL_SESSION_TTL_SECONDS', 60), 60))
# shellui-django caps internal assertion JWT ``exp - iat`` at 60 seconds by default. Only ai-service
# approval assertions may use a higher bound (``MCP_APPROVAL_ASSERTION_MAX_LIFETIME_SECONDS``) so the
# gateway can sign ~10 to 15 minute setup flows; other service issuers stay at 60 seconds.
MCP_APPROVAL_ASSERTION_MAX_LIFETIME_SECONDS = max(60, _env_int('MCP_APPROVAL_ASSERTION_MAX_LIFETIME_SECONDS', 900))
MCP_APPROVAL_SETUP_SESSION_TTL_MIN_SECONDS = max(1, _env_int('MCP_APPROVAL_SETUP_SESSION_TTL_MIN_SECONDS', 600))
MCP_APPROVAL_SETUP_SESSION_TTL_MAX_SECONDS = max(
    MCP_APPROVAL_SETUP_SESSION_TTL_MIN_SECONDS,
    _env_int('MCP_APPROVAL_SETUP_SESSION_TTL_MAX_SECONDS', 900),
)
MCP_RATE_LIMITS = {
    'default': {'limit': 120, 'window': 60},
    'mcp_agent': {'limit': _env_int('MCP_RATE_LIMIT_AGENT', 120), 'window': 60},
    'mcp_downstream_mint': {
        'limit': _env_int('MCP_RATE_LIMIT_DOWNSTREAM_MINT', 300),
        'window': 60,
    },
}
