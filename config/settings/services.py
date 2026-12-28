"""Email-service, webhooks, company deletion, and internal MCP callers."""

import os

from apps.federation.parsing import parse_jwks
from config.service_urls import internal_origin
from config.settings.env import _env_bool, _env_float, _env_int

# Shellui email-service. Unset EMAIL_SERVICE_API_KEY keeps the SMTP / console backend.
EMAIL_SERVICE_URL = (
    os.getenv('EMAIL_SERVICE_URL', 'https://email.shellui.com').strip() or 'https://email.shellui.com'
).rstrip('/')
EMAIL_SERVICE_INTERNAL_URL = os.getenv('EMAIL_SERVICE_INTERNAL_URL', '').strip()
EMAIL_SERVICE_HTTP_URL = internal_origin(EMAIL_SERVICE_URL, EMAIL_SERVICE_INTERNAL_URL)
EMAIL_SERVICE_API_KEY = os.getenv('EMAIL_SERVICE_API_KEY', '').strip()
EMAIL_SERVICE_TIMEOUT_SECONDS = _env_float('EMAIL_SERVICE_TIMEOUT_SECONDS', 5.0)
EMAIL_SERVICE_SEND_ATTEMPTS = _env_int('EMAIL_SERVICE_SEND_ATTEMPTS', 3)
EMAIL_SERVICE_RETRY_MAX_SLEEP_SECONDS = _env_float('EMAIL_SERVICE_RETRY_MAX_SLEEP_SECONDS', 1.0)

# Webhooks (domain events to HTTPS endpoints). DB outbox; retries run on the scheduler.
ACTIONS_WEBHOOK_TIMEOUT_SECONDS = _env_float('ACTIONS_WEBHOOK_TIMEOUT_SECONDS', 5.0)
ACTIONS_OUTBOX_MAX_ATTEMPTS = _env_int('ACTIONS_OUTBOX_MAX_ATTEMPTS', 8)
ACTIONS_WEBHOOK_ALLOW_PRIVATE = _env_bool('ACTIONS_WEBHOOK_ALLOW_PRIVATE', False)
ACTIONS_WEBHOOK_RETRY_LEASE_SECONDS = _env_int('ACTIONS_WEBHOOK_RETRY_LEASE_SECONDS', 120)
ACTIONS_WEBHOOK_DISPATCH_WORKERS = _env_int('ACTIONS_WEBHOOK_DISPATCH_WORKERS', 4)
ACTIONS_WEBHOOK_SYNC_DELIVERY = _env_bool('ACTIONS_WEBHOOK_SYNC_DELIVERY', False)
MAGIC_LINK_EMAIL_DEFAULT_LANGUAGE = (
    os.getenv('MAGIC_LINK_EMAIL_DEFAULT_LANGUAGE', 'en').strip().lower() or 'en'
)
# Company deletion (docs/company-deletion.md). Origins of this region's services, each told to
# purge a deleted company at DELETION_PATH. Unset: that service is skipped with a warning.
# Email uses EMAIL_SERVICE_URL above when EMAIL_SERVICE_API_KEY is set.
STORAGE_SERVICE_URL = os.getenv('STORAGE_SERVICE_URL', '').strip()
STORAGE_SERVICE_INTERNAL_URL = os.getenv('STORAGE_SERVICE_INTERNAL_URL', '').strip()
STORAGE_SERVICE_HTTP_URL = internal_origin(STORAGE_SERVICE_URL, STORAGE_SERVICE_INTERNAL_URL)
HOSTING_SERVICE_URL = os.getenv('HOSTING_SERVICE_URL', '').strip()
HOSTING_SERVICE_INTERNAL_URL = os.getenv('HOSTING_SERVICE_INTERNAL_URL', '').strip()
HOSTING_SERVICE_HTTP_URL = internal_origin(HOSTING_SERVICE_URL, HOSTING_SERVICE_INTERNAL_URL)
SAAS_SERVICE_URL = os.getenv('SAAS_SERVICE_URL', '').strip()
AI_SERVICE_URL = os.getenv('AI_SERVICE_URL', '').strip().rstrip('/')
AI_SERVICE_ISSUER = (os.getenv('AI_SERVICE_ISSUER', '') or AI_SERVICE_URL).strip().rstrip('/')
AI_SERVICE_JWKS = parse_jwks(os.getenv('AI_SERVICE_JWKS', ''))
AI_SERVICE_JWKS_URL = os.getenv('AI_SERVICE_JWKS_URL', '').strip()
AI_SERVICE_JWKS_TIMEOUT_SECONDS = _env_float('AI_SERVICE_JWKS_TIMEOUT_SECONDS', 10.0)
# Internal MCP assertion callers (apps/agents/internal_callers.py). Each service signs RS256 with its
# own key. A caller is trusted only when its issuer is set; its key comes from inline JWKS or JWKS URL.
STORAGE_SERVICE_ISSUER = os.getenv('STORAGE_SERVICE_ISSUER', '').strip().rstrip('/')
STORAGE_SERVICE_JWKS = parse_jwks(os.getenv('STORAGE_SERVICE_JWKS', ''))
STORAGE_SERVICE_JWKS_URL = os.getenv('STORAGE_SERVICE_JWKS_URL', '').strip()
HOSTING_SERVICE_ISSUER = os.getenv('HOSTING_SERVICE_ISSUER', '').strip().rstrip('/')
HOSTING_SERVICE_JWKS = parse_jwks(os.getenv('HOSTING_SERVICE_JWKS', ''))
HOSTING_SERVICE_JWKS_URL = os.getenv('HOSTING_SERVICE_JWKS_URL', '').strip()
EMAIL_SERVICE_ISSUER = os.getenv('EMAIL_SERVICE_ISSUER', '').strip().rstrip('/')
EMAIL_SERVICE_JWKS = parse_jwks(os.getenv('EMAIL_SERVICE_JWKS', ''))
EMAIL_SERVICE_JWKS_URL = os.getenv('EMAIL_SERVICE_JWKS_URL', '').strip()
INTERNAL_CALLER_JWKS_TIMEOUT_SECONDS = _env_float('INTERNAL_CALLER_JWKS_TIMEOUT_SECONDS', 10.0)
COMPANY_DELETION_TIMEOUT_SECONDS = float(os.getenv('COMPANY_DELETION_TIMEOUT_SECONDS', '10') or '10')
# saas-service region webhook (``/api/v1/webhooks/<region>``) and its secret, for identity.company.deleted.
DASHBOARD_WEBHOOK_URL = os.getenv('DASHBOARD_WEBHOOK_URL', '').strip()
DASHBOARD_WEBHOOK_INTERNAL_URL = os.getenv('DASHBOARD_WEBHOOK_INTERNAL_URL', '').strip()
DASHBOARD_WEBHOOK_HTTP_URL = internal_origin(DASHBOARD_WEBHOOK_URL, DASHBOARD_WEBHOOK_INTERNAL_URL)
DASHBOARD_WEBHOOK_SECRET = os.getenv('DASHBOARD_WEBHOOK_SECRET', '').strip()
# Public Shellui dashboard origin (saas). Used for optional ``global_mcp_url`` on MCP personal status
# when GLOBAL_MCP_URL is empty.
DASHBOARD_PUBLIC_URL = (os.getenv('DASHBOARD_PUBLIC_URL', '') or '').strip().rstrip('/')
# Full global MCP URL for personal status (https://ai.shellui.com/mcp). Empty keeps the dashboard hint.
GLOBAL_MCP_URL = (os.getenv('GLOBAL_MCP_URL', '') or '').strip()
