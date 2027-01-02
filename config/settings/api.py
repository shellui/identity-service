"""Django REST framework and OpenAPI settings."""

from config.settings.env import VERSION

REST_FRAMEWORK = {
    'EXCEPTION_HANDLER': 'apps.authapi.exceptions.browser_oauth_exception_handler',
    'DEFAULT_SCHEMA_CLASS': 'apps.authapi.mcp_schema.McpAutoSchema',
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'apps.authapi.authentication.ShellUIJWTAuthentication',
    ],
    'DEFAULT_PERMISSION_CLASSES': [
        'apps.authapi.permissions.ShellUIPermission',
    ],
    'DEFAULT_RENDERER_CLASSES': [
        'rest_framework.renderers.JSONRenderer',
        'apps.authapi.renderers.SignInPageRenderer',
    ],
}

SPECTACULAR_SETTINGS = {
    'TITLE': 'Shellui Auth API',
    'DESCRIPTION': (
        'API documentation. Use **Authorize** and enter `Bearer <token>` or paste the raw JWT; '
        'Swagger sends `Authorization: Bearer …` for operations that require **bearerAuth**.'
    ),
    'VERSION': VERSION,
    'SERVE_INCLUDE_SCHEMA': False,
    # ReDoc and Swagger UI ship from the sidecar package, pinned with the app, and are served
    # from our own static files. The CDN's redoc@latest moved to 3.x (an ES module) and broke
    # the page, so nothing on the docs pages loads from an unpinned CDN anymore.
    'REDOC_DIST': 'SIDECAR',
    'SWAGGER_UI_DIST': 'SIDECAR',
    'SWAGGER_UI_FAVICON_HREF': 'SIDECAR',
    'SWAGGER_UI_SETTINGS': {
        'persistAuthorization': True,
    },
    'TAGS': [
        {'name': 'auth-session', 'description': 'Session lifecycle endpoints (settings, token refresh, logout, JWKS).'},
        {'name': 'auth-social', 'description': 'OAuth/social login flow endpoints.'},
        {'name': 'auth-profile', 'description': 'Current authenticated user profile and metadata.'},
        {'name': 'auth-preferences', 'description': 'Current authenticated user preferences.'},
        {
            'name': 'auth-navigation',
            'description': 'Per-user Shellui navigation overlay for the authenticated account.',
        },
        {'name': 'directory-users', 'description': 'User directory management for staff/company owners.'},
        {'name': 'directory-groups', 'description': 'Group management for staff/company owners.'},
        {'name': 'oauth-clients', 'description': 'Company OAuth client mappings.'},
        {'name': 'oauth-social-apps', 'description': 'SocialApp key catalog and setup flows.'},
        {'name': 'audit-events', 'description': 'Login audit events and filters.'},
        {'name': 'personal-access-tokens', 'description': 'User-personal JWT access tokens (read-only or read/write).'},
        {'name': 'companies', 'description': 'Company membership and company settings endpoints.'},
        {'name': 'mcp-tools', 'description': 'Operations exposed to MCP agents (Shellui admin and list_services).'},
        {'name': 'mcp-admin', 'description': 'Human-only MCP agent administration (approvals, pause, revoke).'},
        {
            'name': 'mcp-oauth',
            'description': 'MCP OAuth authorization server, including the device authorization grant.',
        },
        {'name': 'scim', 'description': 'SCIM provisioning configuration and bearer tokens.'},
        {'name': 'auth-admin', 'description': 'Company auth method toggles and sign-in configuration.'},
        {'name': 'oauth-redirects', 'description': 'OAuth redirect URI allowlist.'},
        {'name': 'actions-admin', 'description': 'Shellui Actions webhook rules and deliveries.'},
        {'name': 'scheduled-jobs', 'description': 'Internal scheduled job introspection (staff).'},
    ],
    # Choice fields keep their own help text. The generated "* `value` - label"
    # list is not a description an agent can use.
    'ENUM_GENERATE_CHOICE_DESCRIPTION': False,
    'POSTPROCESSING_HOOKS': [
        'apps.authapi.spectacular_hooks.postprocess_mcp_tool_tags',
    ],
    'PREPROCESSING_HOOKS': [
        'apps.authapi.spectacular_hooks.preprocessing_exclude_internal_endpoints',
    ],
}
