"""Register identity-service domain events (``identity.*`` prefix)."""

from apps.actions.registry import DomainEventType, EventFieldDoc, register_event

_USER = (
    EventFieldDoc('user_id', 'Internal user primary key', 42),
    EventFieldDoc('email', 'Primary email when available', 'ada@acme.com'),
    EventFieldDoc('username', 'Login username', 'ada@acme.com'),
    EventFieldDoc('source', 'Channel: oauth, admin, self, scim, …', 'oauth'),
    EventFieldDoc(
        'language',
        'User UI language from UserPreference (e.g. en, fr)',
        'en',
    ),
    EventFieldDoc(
        'region',
        'User region / timezone preference from UserPreference',
        'Europe/Paris',
    ),
)

_INVITATION = (
    EventFieldDoc('invitation_id', 'Invitation primary key', 7),
    EventFieldDoc('email', 'Invited email (lowercase)', 'ada@acme.com'),
    EventFieldDoc('language', 'Invitation email language (en, fr)', 'fr'),
    EventFieldDoc('invited_by', 'Email of the admin who sent the invitation', 'grace@acme.com'),
    EventFieldDoc(
        'invitation_url',
        'App URL the invitation links to (not a sign-in credential); null when not provided',
        'https://app.acme.com/',
    ),
    EventFieldDoc('source', 'Always invitation', 'invitation'),
)

_ACCOUNT_USER = _USER + (
    EventFieldDoc('oauth_provider', 'OAuth provider id when source=oauth', 'github'),
)

register_event(
    DomainEventType(
        id='identity.scim.user.provisioned',
        label='SCIM user provisioned',
        description='Company access was enabled for a user via SCIM (create or re-enable). The user account may already exist.',
        payload_fields=_USER,
    )
)

register_event(
    DomainEventType(
        id='identity.scim.user.deprovisioned',
        label='SCIM user deprovisioned',
        description='Company access was disabled via SCIM (deprovision). The user account is not deleted.',
        payload_fields=_USER,
    )
)

register_event(
    DomainEventType(
        id='identity.user.created',
        label='User account created',
        description='A new Django user row was created (OAuth first sign-in or admin), scoped to the company in context.',
        payload_fields=_ACCOUNT_USER,
    )
)

register_event(
    DomainEventType(
        id='identity.user.invited',
        label='User invited',
        description=(
            'A company owner or staff member invited someone by email. No account is created yet: '
            'the invitee gets access on their first sign-in with that email. When the company has an '
            'enabled webhook rule for this event, identity-service skips its own invitation email.'
        ),
        payload_fields=_INVITATION,
    )
)

register_event(
    DomainEventType(
        id='identity.user.invitation_revoked',
        label='User invitation revoked',
        description=(
            'A company owner or staff member revoked a pending invitation. Sign-in with that email is '
            'refused for this company until a new invitation is sent.'
        ),
        payload_fields=_INVITATION
        + (EventFieldDoc('revoked_by', 'Email of the admin who revoked the invitation', 'grace@acme.com'),),
    )
)

register_event(
    DomainEventType(
        id='identity.user.linked',
        label='Account linked to the global identity',
        description=(
            'An existing account on this region was linked to a global account with the same email, '
            'after both sides proved the address. Event log only, no webhook.'
        ),
        payload_fields=_USER + (EventFieldDoc('global_subject', 'Subject of the global account', 'a1b2c3'),),
        webhook=False,
    )
)

register_event(
    DomainEventType(
        id='identity.user.deleted',
        label='User account deleted',
        description='The user account was permanently deleted. Emitted once per company membership before removal.',
        payload_fields=_USER,
    )
)

register_event(
    DomainEventType(
        id='identity.user.updated',
        label='User updated',
        description=(
            'A tracked profile field changed: name, email, username, explicit avatar, language, '
            'region, company access (active), Django account flag (is_active), direct groups, or '
            'owner role. Emitted only when at least one of those fields changes, from the REST API, '
            'Django admin, or SCIM. changed_fields lists the names. Tokens and sign-in links are omitted.'
        ),
        payload_fields=_USER
        + (
            EventFieldDoc('name', 'Display name', 'Ada Lovelace'),
            EventFieldDoc('active', 'Company access is enabled for this company', True),
            EventFieldDoc('is_active', 'Django account is active', True),
            EventFieldDoc('role', 'owner or member in this company', 'member'),
            EventFieldDoc('group_ids', 'Direct company group ids', [7]),
            EventFieldDoc('avatar_url', 'Explicit avatar URL, or null', None),
            EventFieldDoc('changed_fields', 'Tracked fields that changed', ['name']),
        ),
        sensitive_fields=(
            'token',
            'magic_link_url',
            'password',
            'secret',
            'refresh_token',
            'access_token',
            'id_token',
            'authorization',
        ),
    )
)

register_event(
    DomainEventType(
        id='identity.company.mcp_enabled.changed',
        label='Company MCP policy changed',
        description=(
            'A company owner or staff member turned MCP on or off for this company. '
            'Recorded in the company event log.'
        ),
        payload_fields=_USER
        + (
            EventFieldDoc('state', 'New policy: on or off', 'off'),
            EventFieldDoc('previous_state', 'Previous policy: on or off', 'on'),
        ),
        webhook=False,
    )
)

register_event(
    DomainEventType(
        id='identity.navigation_overlay.updated',
        label='Navigation overlay updated',
        description=(
            'The authenticated user saved a navigation overlay for this company. '
            'app_ids lists the installed third-party app ids. Recorded in the company event log.'
        ),
        payload_fields=_USER
        + (EventFieldDoc('app_ids', 'Installed third-party app ids', ['notes']),),
        webhook=False,
    )
)

register_event(
    DomainEventType(
        id='identity.navigation_overlay.deleted',
        label='Navigation overlay deleted',
        description=(
            'The navigation overlay for this user and company was deleted, from the API or Django admin.'
        ),
        payload_fields=_USER,
        webhook=False,
    )
)

_GROUP = (
    EventFieldDoc('group_id', 'CompanyGroup primary key', 7),
    EventFieldDoc('display_name', 'Group display name', 'Engineering'),
    EventFieldDoc('source', 'Group source (manual or scim)', 'scim'),
    EventFieldDoc('external_id', 'SCIM externalId when set', None),
)

register_event(
    DomainEventType(
        id='identity.group.created',
        label='Group created',
        description='A company group was created.',
        payload_fields=_GROUP,
    )
)

register_event(
    DomainEventType(
        id='identity.group.updated',
        label='Group updated',
        description='Group metadata (display name, external id) changed.',
        payload_fields=_GROUP
        + (EventFieldDoc('changed_fields', 'Changed fields', ['display_name']),),
    )
)

register_event(
    DomainEventType(
        id='identity.group.deleted',
        label='Group deleted',
        description='A company group was removed.',
        payload_fields=_GROUP,
    )
)

register_event(
    DomainEventType(
        id='identity.group.membership_changed',
        label='Group membership changed',
        description='Direct members or nested groups on a group were added or removed.',
        payload_fields=_GROUP
        + (
            EventFieldDoc('change', 'Summary of change', 'members_replaced'),
            EventFieldDoc('user_ids', 'Affected user ids when applicable', [1, 2]),
            EventFieldDoc('nested_group_ids', 'Affected nested group ids', []),
        ),
    )
)

register_event(
    DomainEventType(
        id='identity.scim.token.created',
        label='SCIM token created',
        description='A new SCIM bearer token was issued for the company.',
        payload_fields=(
            EventFieldDoc('token_id', 'Token UUID', '00000000-0000-0000-0000-000000000001'),
            EventFieldDoc('name', 'Operator label for the token', 'Okta prod'),
            EventFieldDoc('token_prefix', 'First characters shown in admin', 'abc123'),
        ),
    )
)

register_event(
    DomainEventType(
        id='identity.scim.token.revoked',
        label='SCIM token revoked',
        description='A SCIM bearer token was revoked.',
        payload_fields=(
            EventFieldDoc('token_id', 'Token UUID', '00000000-0000-0000-0000-000000000001'),
            EventFieldDoc('name', 'Operator label', 'Okta prod'),
            EventFieldDoc('token_prefix', 'Prefix shown in admin', 'abc123'),
        ),
    )
)

register_event(
    DomainEventType(
        id='identity.auth.magic_link.requested',
        label='Magic link requested',
        description=(
            'A user requested a passwordless email sign-in link for this company. '
            'Notification only: the payload has request_id and expires_at but never the sign-in '
            'link or token. Identity always sends the sign-in email itself.'
        ),
        payload_fields=_USER
        + (
            EventFieldDoc('request_id', 'Magic link request UUID', '00000000-0000-0000-0000-000000000001'),
            EventFieldDoc('expires_at', 'ISO8601 expiry for the link', '2026-09-25T10:00:00+00:00'),
        ),
        # Never sent or stored. Kept here so a future caller cannot leak them by mistake.
        sensitive_fields=('magic_link_url', 'token', 'raw_token'),
    )
)

_LOGIN = (
    EventFieldDoc('provider', 'Sign-in method (github, google, saml, magic_link, django_admin, …)', 'github'),
    EventFieldDoc('is_staff_at_event', 'Present and true when the user was Django staff', True),
    EventFieldDoc('ip_hash', 'Salted SHA-256 of the client IP (raw IP is never stored)', 'b5bb9d80…'),
    EventFieldDoc('user_agent', 'User-Agent, truncated to 512 characters', 'Mozilla/5.0 …'),
    EventFieldDoc('client_timezone', 'IANA timezone sent by the client', 'Europe/Paris'),
    EventFieldDoc('client_device_id_hash', 'Salted SHA-256 of the optional client device id', '7d865e95…'),
    EventFieldDoc('client_country', 'GeoIP country when configured', 'FR'),
    EventFieldDoc('client_city', 'GeoIP city when configured', 'Paris'),
    EventFieldDoc('device_kind', 'Client kind when the sign-in is a device approval (cli)', 'cli'),
    EventFieldDoc(
        'identity_session',
        'started when this sign-in also opened the identity browser session; ended when that session was cleared',
        'started',
    ),
)

register_event(
    DomainEventType(
        id='identity.auth.login.succeeded',
        label='Sign-in succeeded',
        description='A user signed in (OAuth, SAML, magic link, Django admin, or the Shellui CLI). Event log only.',
        payload_fields=_LOGIN,
        webhook=False,
    )
)

register_event(
    DomainEventType(
        id='identity.auth.login.failed',
        label='Sign-in failed',
        description=(
            'A sign-in attempt was refused. The user is linked when it could be resolved. '
            'Event log only: anonymous traffic can trigger it, so it is never sent to webhooks.'
        ),
        payload_fields=_LOGIN
        + (EventFieldDoc('failure_reason', 'Why the sign-in was refused', 'Company access is disabled.'),),
        webhook=False,
    )
)

register_event(
    DomainEventType(
        id='identity.scim.provisioning_conflict',
        label='SCIM provisioning conflict',
        description='SCIM returned HTTP 409 (for example displayName collision).',
        payload_fields=(
            EventFieldDoc('display_name', 'Requested display name', 'Engineering'),
            EventFieldDoc('operation', 'create or rename', 'create'),
            EventFieldDoc('conflicting_group_id', 'Existing group id', 3),
            EventFieldDoc('conflicting_group_source', 'manual or scim', 'manual'),
            EventFieldDoc('http_status', 'HTTP status recorded', 409),
            EventFieldDoc('channel', 'Provisioning channel', 'scim'),
        ),
    )
)

# Platform events: one per finished scheduled job run. No company, staff only, never sent
# to webhooks or email-service. See docs/scheduled-jobs.md#monitoring.
_SCHEDULED_JOB = (
    EventFieldDoc('run_id', 'ScheduledJobRun id', 1234),
    EventFieldDoc('job', 'Job name: retry_webhooks or purge_expired_data', 'retry_webhooks'),
    EventFieldDoc('trigger', 'celery (in-container beat) or command (external scheduler)', 'celery'),
    EventFieldDoc('duration_ms', 'Run duration in milliseconds', 412),
    EventFieldDoc(
        'counts',
        'Items processed, per kind',
        {'webhook_deliveries_attempted': 3, 'webhook_deliveries_succeeded': 3},
    ),
    EventFieldDoc('host', 'Host name and process id that ran the job', 'identity-7f9c:41'),
)

register_event(
    DomainEventType(
        id='identity.scheduled_job.succeeded',
        label='Scheduled job succeeded',
        description='A scheduled job run finished without error. Platform event, staff only.',
        payload_fields=_SCHEDULED_JOB,
        webhook=False,
        staff_only=True,
    )
)

register_event(
    DomainEventType(
        id='identity.federation.authorize.succeeded',
        label='Upstream authorize succeeded',
        description=(
            'This instance, in the provider role, issued an authorization code for a silent sign-in. '
            'Other instance roles do not emit or list this event.'
        ),
        payload_fields=(
            EventFieldDoc('user_id', 'Internal user primary key', 42),
            EventFieldDoc('email', 'Primary email when available', 'ada@acme.com'),
            EventFieldDoc('client_id', 'Relying party client id', 'region-app'),
            EventFieldDoc('source', 'Always federation', 'federation'),
        ),
    )
)

register_event(
    DomainEventType(
        id='identity.federation.backchannel_logout.sent',
        label='Back-channel logout sent',
        description=(
            'This instance, in the provider role, sent a logout token to a relying party. '
            'Other instance roles do not emit or list this event.'
        ),
        payload_fields=(
            EventFieldDoc('user_id', 'Internal user primary key', 42),
            EventFieldDoc('email', 'Primary email when available', 'ada@acme.com'),
            EventFieldDoc('client_id', 'Relying party client id', 'region-app'),
            EventFieldDoc('source', 'Always federation', 'federation'),
        ),
    )
)

register_event(
    DomainEventType(
        id='identity.mcp.call',
        label='MCP tool call',
        description=(
            'Historical. Identity no longer records MCP tool calls. '
            'New tool-call logs are stored in ai-service.'
        ),
        payload_fields=(
            EventFieldDoc('agent_id', 'Agent uuid', '00000000-0000-0000-0000-000000000001'),
            EventFieldDoc('service', 'Service id', 'identity'),
            EventFieldDoc('tool', 'Tool name', 'list_services'),
            EventFieldDoc('status_code', 'HTTP status from the underlying API call', 200),
        ),
        webhook=False,
    )
)

register_event(
    DomainEventType(
        id='identity.mcp.approval_decision',
        label='MCP approval decision',
        description=(
            'A human or client decided an MCP tool approval. '
            'Summary form: {actor_email} {status} {tool_name} for {agent_name}. '
            'When the caller sent them, data also includes consent (in_chat or link) and client_name.'
        ),
        payload_fields=(
            EventFieldDoc('approval_id', 'Approval uuid', '00000000-0000-0000-0000-000000000001'),
            EventFieldDoc('actor_email', 'Decider email when known', 'ada@acme.com'),
            EventFieldDoc(
                'status',
                'approved, denied, expired, client_allowed, client_denied, or client_session_allowed',
                'approved',
            ),
            EventFieldDoc('tool_name', 'Tool or action name', 'delete_object'),
            EventFieldDoc('agent_name', 'Agent display name', 'ChatGPT connector'),
            EventFieldDoc('service', 'Service id', 'storage'),
            EventFieldDoc('consent', 'Decision channel when known: in_chat or link', 'in_chat'),
            EventFieldDoc('client_name', 'MCP client name when known', 'Claude'),
        ),
        webhook=False,
    )
)

register_event(
    DomainEventType(
        id='identity.scheduled_job.failed',
        label='Scheduled job failed',
        description='A scheduled job run raised an error. Platform event, staff only.',
        payload_fields=_SCHEDULED_JOB
        + (
            EventFieldDoc('error_key', 'Stable error key (database_error, redis_error, …)', 'database_error'),
            EventFieldDoc('error_class', 'Exception class name', 'OperationalError'),
        ),
        webhook=False,
        staff_only=True,
    )
)
