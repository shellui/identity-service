import uuid

from django.conf import settings
from django.db import models


class UserActivity(models.Model):
    """
    Tracks when a user last interacted in a way we care about (sign-in or token refresh).

    Distinct from ``User.last_login`` (Django session login / OAuth signal); ``last_seen_at``
    also moves on refresh-token use so MAU reflects active API clients.
    """

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='activity',
    )
    last_seen_at = models.DateTimeField(db_index=True)

    class Meta:
        ordering = ['-last_seen_at']

    def __str__(self) -> str:
        return f'UserActivity(user_id={self.user_id})'


class UserPreference(models.Model):
    LANGUAGE_EN = 'en'
    LANGUAGE_FR = 'fr'
    LANGUAGE_CHOICES = [
        (LANGUAGE_EN, 'English'),
        (LANGUAGE_FR, 'French'),
    ]

    COLOR_SCHEME_LIGHT = 'light'
    COLOR_SCHEME_DARK = 'dark'
    COLOR_SCHEME_SYSTEM = 'system'
    COLOR_SCHEME_CHOICES = [
        (COLOR_SCHEME_LIGHT, 'Light'),
        (COLOR_SCHEME_DARK, 'Dark'),
        (COLOR_SCHEME_SYSTEM, 'System'),
    ]

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        related_name='preference',
        on_delete=models.CASCADE,
    )
    theme_name = models.CharField(max_length=100, default='default')
    language = models.CharField(max_length=8, choices=LANGUAGE_CHOICES, default=LANGUAGE_EN)
    region = models.CharField(max_length=64, default='UTC')
    color_scheme = models.CharField(
        max_length=16,
        choices=COLOR_SCHEME_CHOICES,
        default=COLOR_SCHEME_SYSTEM,
    )
    updated_at = models.DateTimeField(auto_now=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['user_id']

    def __str__(self) -> str:
        return f'UserPreference(user_id={self.user_id})'


class UserNavigationOverlay(models.Model):
    """Shellui navigation overlay (schema version 1), one row per user and company."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        related_name='navigation_overlays',
        on_delete=models.CASCADE,
        # The (user, company) unique constraint already indexes user first.
        db_index=False,
    )
    company = models.ForeignKey(
        'companies.Company',
        related_name='navigation_overlays',
        on_delete=models.CASCADE,
    )
    document = models.JSONField()
    updated_at = models.DateTimeField(auto_now=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=['user', 'company'],
                name='uniq_user_navigation_overlay_user_company',
            ),
        ]
        ordering = ['user_id', 'company_id']

    def __str__(self) -> str:
        return f'UserNavigationOverlay(user_id={self.user_id}, company_id={self.company_id})'


class StaffAdminGuard(models.Model):
    """Per-account lockout and TOTP secret for Django staff sign-in."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='staff_admin_guard',
    )
    # Fernet ciphertext (``enc1:...``). Read and write it through ``secret`` and ``set_secret``.
    totp_secret = models.CharField(max_length=255, blank=True, default='')
    totp_confirmed_at = models.DateTimeField(null=True, blank=True)
    # Counter of the last accepted 30 second step. A code at or below it is a replay.
    totp_last_step = models.BigIntegerField(default=0)
    failed_attempts = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)

    def set_secret(self, plain: str) -> None:
        from apps.authapi.secret_box import encrypt_text

        self.totp_secret = encrypt_text(plain)
        self.totp_last_step = 0

    @property
    def secret(self) -> str:
        """The decrypted secret, or an empty string when none is set or it cannot be read."""
        from apps.authapi.secret_box import SecretBoxError, decrypt_text

        try:
            return decrypt_text(self.totp_secret)
        except SecretBoxError:
            return ''

    def __str__(self) -> str:
        return f'StaffAdminGuard(user_id={self.user_id})'


class PersonalAccessToken(models.Model):
    """
    Metadata for a long-lived JWT (Shellui access token shape with ``pat_id`` and ``pat_ro``).

    The secret is only the signed JWT returned once at creation; we store ``jti`` to validate
    revocation. ``read_only`` must match claim ``pat_ro``. ``access_global_metrics`` is retained
    and unused: new tokens do not set it, and the API does not accept it.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        'companies.Company',
        on_delete=models.CASCADE,
        related_name='personal_access_tokens',
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='personal_access_tokens',
    )
    jti = models.CharField(max_length=255, db_index=True)
    read_only = models.BooleanField(
        default=False,
        help_text='If True, only safe HTTP methods are allowed when this PAT is used.',
    )
    access_global_metrics = models.BooleanField(
        default=False,
        help_text='Retained column. Global metrics access is no longer issued or accepted.',
    )
    name = models.CharField(max_length=200, blank=True)
    app_id = models.CharField(
        max_length=80,
        null=True,
        blank=True,
        help_text='App the token is bound to (aud "app:" plus this id). Empty for a plain token.',
    )
    created_at = models.DateTimeField(auto_now_add=True)
    revoked_at = models.DateTimeField(null=True, blank=True, db_index=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Personal access token'
        verbose_name_plural = 'Personal access tokens'
        indexes = [
            models.Index(fields=['company', '-created_at']),
            models.Index(fields=['user', '-created_at']),
        ]

    def __str__(self) -> str:
        return f'PersonalAccessToken(id={self.pk}, company_id={self.company_id})'


class RefreshTokenSession(models.Model):
    """
    Server-side refresh token registry for rotation and logout revocation.

    Each issued refresh JWT ``jti`` maps to one row. Rotation revokes the prior row and
    issues a new ``jti`` in the same ``family_id``. Presenting a revoked refresh token
    revokes the entire family (reuse detection).
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='refresh_token_sessions',
    )
    company = models.ForeignKey(
        'companies.Company',
        on_delete=models.CASCADE,
        related_name='refresh_token_sessions',
    )
    jti = models.CharField(max_length=255, unique=True, db_index=True)
    family_id = models.UUIDField(db_index=True)
    expires_at = models.DateTimeField(db_index=True)
    revoked_at = models.DateTimeField(null=True, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    # Empty for a browser session. ``cli`` is a Shellui CLI device login.
    kind = models.CharField(max_length=16, blank=True, default='')
    user_agent = models.CharField(max_length=512, blank=True, default='')
    # Django session key of the browser that was given these tokens. Empty when
    # the issuer had no identity browser session. ``/oauth/logout`` revokes that key only.
    browser_session_key = models.CharField(max_length=40, blank=True, default='', db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['user', '-created_at']),
            models.Index(fields=['family_id', 'revoked_at']),
        ]

    def __str__(self) -> str:
        return f'RefreshTokenSession(id={self.pk}, user_id={self.user_id})'


class CliDeviceAuthorization(models.Model):
    """RFC 8628 device grant for the Shellui CLI (``client_id=shellui-cli``).

    Separate from MCP device grants. ``device_code`` and ``user_code`` are stored as
    SHA-256 digests only. Approval issues a normal app session, not an agent token.
    """

    KIND_CLI = 'cli'
    CLIENT_ID = 'shellui-cli'

    STATUS_PENDING = 'pending'
    STATUS_APPROVED = 'approved'
    STATUS_DENIED = 'denied'
    STATUS_EXPIRED = 'expired'
    STATUS_CONSUMED = 'consumed'
    STATUS_CHOICES = [
        (STATUS_PENDING, 'Pending'),
        (STATUS_APPROVED, 'Approved'),
        (STATUS_DENIED, 'Denied'),
        (STATUS_EXPIRED, 'Expired'),
        (STATUS_CONSUMED, 'Consumed'),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    kind = models.CharField(max_length=16, default=KIND_CLI)
    client_id = models.CharField(max_length=64, default=CLIENT_ID)
    device_code_digest = models.CharField(max_length=64, unique=True)
    user_code_digest = models.CharField(max_length=64, unique=True)
    company = models.ForeignKey(
        'companies.Company',
        on_delete=models.CASCADE,
        related_name='cli_device_authorizations',
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='cli_device_authorizations',
    )
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_PENDING)
    poll_interval = models.PositiveSmallIntegerField(default=5)
    last_poll_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField()
    approved_at = models.DateTimeField(null=True, blank=True)
    denied_at = models.DateTimeField(null=True, blank=True)
    consumed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    # Shown on the approval page. Captured when the CLI asked for a code. Not the browser.
    request_ip = models.CharField(max_length=64, blank=True, default='')
    request_user_agent = models.CharField(max_length=512, blank=True, default='')
    auth_provider = models.CharField(max_length=32, blank=True, default='')

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['status', 'expires_at']),
        ]

    def __str__(self) -> str:
        return f'cli:{self.company_id}:{self.status}'


class OAuthSessionDeliveryCode(models.Model):
    """
    One-time OAuth login delivery code exchanged for JWTs via POST /api/v1/oauth/session.

    Replaces URL-fragment token delivery (H-03). Codes are short-lived and single-use.
    """

    code = models.CharField(max_length=64, unique=True, db_index=True)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='oauth_session_delivery_codes',
    )
    company = models.ForeignKey(
        'companies.Company',
        on_delete=models.CASCADE,
        related_name='oauth_session_delivery_codes',
    )
    redirect_to = models.CharField(max_length=2048)
    # S256 code_challenge for desktop custom-scheme redirects. Never the verifier.
    code_challenge = models.CharField(max_length=128, blank=True, default='')
    token_payload = models.JSONField()
    expires_at = models.DateTimeField(db_index=True)
    redeemed_at = models.DateTimeField(null=True, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f'OAuthSessionDeliveryCode(code={self.code[:8]}…)'


class MagicLinkToken(models.Model):
    """
    One-time company-scoped magic link for passwordless email login.

    Only a SHA-256 hash of the token is stored; the raw secret exists only in email and verify requests.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        'companies.Company',
        on_delete=models.CASCADE,
        related_name='magic_link_tokens',
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='magic_link_tokens',
    )
    email = models.EmailField(max_length=254, db_index=True)
    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    redirect_to = models.CharField(max_length=2048)
    # S256 code_challenge when the link returns to a desktop app. Never the verifier.
    code_challenge = models.CharField(max_length=128, blank=True, default='')
    expires_at = models.DateTimeField(db_index=True)
    consumed_at = models.DateTimeField(null=True, blank=True, db_index=True)
    client_timezone = models.CharField(max_length=64, blank=True)
    client_device_id = models.CharField(max_length=128, blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['company', 'email', '-created_at']),
        ]

    def __str__(self) -> str:
        return f'MagicLinkToken(id={self.pk}, email={self.email})'
