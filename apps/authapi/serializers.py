from rest_framework import serializers
from shellui_django.mcp.fields import McpDestinationCharField, McpDestinationEmailField


class ShellUIOpenAPISerializer(serializers.Serializer):
    """Placeholder for APIView classes documented via @extend_schema_view."""


class ProviderAuthorizeSerializer(serializers.Serializer):
    redirect_uri = serializers.CharField(max_length=2048)


class ProviderCallbackSerializer(serializers.Serializer):
    code = serializers.CharField()
    redirect_uri = serializers.CharField(max_length=2048)
    code_challenge = serializers.CharField(required=False, allow_blank=True, max_length=128)
    code_challenge_method = serializers.CharField(required=False, allow_blank=True, max_length=16)
    code_verifier = serializers.CharField(required=False, allow_blank=True, max_length=128)
    client_timezone = serializers.CharField(required=False, allow_blank=True, max_length=64)
    client_device_id = serializers.CharField(required=False, allow_blank=True, max_length=128)


class ShellUIOAuthExchangeSerializer(serializers.Serializer):
    provider = serializers.CharField(max_length=64)
    code = serializers.CharField()
    redirect_uri = serializers.CharField(max_length=2048)
    code_challenge = serializers.CharField(required=False, allow_blank=True, max_length=128)
    code_challenge_method = serializers.CharField(required=False, allow_blank=True, max_length=16)
    code_verifier = serializers.CharField(required=False, allow_blank=True, max_length=128)
    company_oauth_client_id = serializers.IntegerField(required=False, min_value=1)
    client_timezone = serializers.CharField(required=False, allow_blank=True, max_length=64)
    client_device_id = serializers.CharField(required=False, allow_blank=True, max_length=128)


class ShellUIRefreshTokenSerializer(serializers.Serializer):
    grant_type = serializers.CharField(required=False, allow_blank=False, default='refresh_token')
    refresh_token = serializers.CharField(required=True, allow_blank=False)


class ShellUIOAuthSessionExchangeSerializer(serializers.Serializer):
    auth_code = serializers.CharField(max_length=128)
    redirect_to = serializers.CharField(max_length=2048)
    code_verifier = serializers.CharField(required=False, allow_blank=True, max_length=128)


class ShellUIMagicLinkRequestSerializer(serializers.Serializer):
    email = serializers.EmailField(max_length=254)
    redirect_to = serializers.CharField(max_length=2048)
    code_challenge = serializers.CharField(required=False, allow_blank=True, max_length=128)
    code_challenge_method = serializers.CharField(required=False, allow_blank=True, max_length=16)
    company_id = serializers.IntegerField(required=False, min_value=1)
    client_timezone = serializers.CharField(required=False, allow_blank=True, max_length=64)
    client_device_id = serializers.CharField(required=False, allow_blank=True, max_length=128)
    language = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=35,
        help_text='UI language of the requester (e.g. "fr" or "fr-FR"). Selects the email locale.',
    )


class ShellUIInvitationCreateSerializer(serializers.Serializer):
    email = McpDestinationEmailField(max_length=254)
    language = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=35,
        help_text='Email language: en or fr.',
    )
    app_url = McpDestinationCharField(
        required=False,
        allow_blank=True,
        max_length=2048,
        help_text=(
            'App URL linked from the email. An http(s) origin must match the company '
            'redirect allowlist. A desktop app uses the exact custom-scheme URI from that '
            'allowlist. Omit to send the email without a link.'
        ),
    )

    def validate_language(self, value: str) -> str:
        from .magic_link import normalize_magic_link_language

        if not (value or '').strip():
            return 'en'
        normalized = normalize_magic_link_language(value)
        if not normalized:
            raise serializers.ValidationError('Unsupported language. Use en or fr.')
        return normalized


class ShellUIMagicLinkConsumeSerializer(serializers.Serializer):
    token = serializers.CharField(max_length=128)
    company_id = serializers.IntegerField(min_value=1)
    code_verifier = serializers.CharField(required=False, allow_blank=True, max_length=128)


class ShellUIAdminAuthMethodsUpdateSerializer(serializers.Serializer):
    enable_magic_link = serializers.BooleanField(
        help_text='Whether email magic-link sign-in is enabled for this company.',
    )


class ShellUILogoutSerializer(serializers.Serializer):
    refresh_token = serializers.CharField(required=False, allow_blank=True, max_length=8192)


class ShellUIUserDeleteSerializer(serializers.Serializer):
    confirm = serializers.BooleanField(
        required=True,
        help_text='Must be true to permanently delete the authenticated user account.',
    )


class ShellUIUserProfileUpdateSerializer(serializers.Serializer):
    name = serializers.CharField(
        required=True,
        allow_blank=False,
        max_length=150,
        help_text='Display name. Stored as first_name (first word) and last_name (the rest).',
    )

    def validate_name(self, value: str) -> str:
        collapsed = ' '.join(value.split())
        if not collapsed:
            raise serializers.ValidationError('Name cannot be blank.')
        return collapsed


class UserPreferenceSerializer(serializers.Serializer):
    themeName = serializers.CharField(required=False, allow_blank=False, max_length=100)
    language = serializers.ChoiceField(required=False, choices=['en', 'fr'])
    region = serializers.CharField(required=False, allow_blank=False, max_length=64)
    colorScheme = serializers.ChoiceField(required=False, choices=['light', 'dark', 'system'])


class ShellUIPersonalAccessTokenCreateSerializer(serializers.Serializer):
    read_only = serializers.BooleanField(required=False, default=False)
    name = serializers.CharField(required=False, allow_blank=True, max_length=200)
    app_id = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=80,
        help_text='Optional app id (catalog slug, for example "acme/kanban"). The token then has '
        'aud "app:acme/kanban", for that app\'s backend. Shellui services reject it.',
    )

    def validate_app_id(self, value):
        from .app_tokens import is_valid_app_id

        if value and not is_valid_app_id(value):
            raise serializers.ValidationError(
                'Use lowercase letters, digits and hyphens, with at most one "/", up to 80 characters.'
            )
        return value

    def validate(self, attrs):
        raw = self.initial_data
        if isinstance(raw, dict) and raw.get('access_global_metrics') in (True, 'true', 'True', 1, '1'):
            raise serializers.ValidationError(
                {'access_global_metrics': 'Global metrics access is no longer accepted.'}
            )
        return attrs


class ShellUIAdminScimTokenCreateSerializer(serializers.Serializer):
    name = serializers.CharField(required=False, allow_blank=True, max_length=200)


class ShellUIAdminUserUpdateSerializer(serializers.Serializer):
    """Partial update for Django user fields plus optional Shellui user_metadata merge (`data`).

    ``is_active`` enables/disables ``CompanyMembership`` for the current company only.
    ``is_staff`` and ``is_superuser`` are not writable here: only Django admin may change them.
    """

    first_name = serializers.CharField(required=False, allow_blank=True, max_length=150)
    last_name = serializers.CharField(required=False, allow_blank=True, max_length=150)
    is_active = serializers.BooleanField(required=False)
    data = serializers.JSONField(required=False)
    group_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1),
        required=False,
        allow_empty=True,
    )


class ShellUIAdminGroupCreateSerializer(serializers.Serializer):
    display_name = serializers.CharField(max_length=150)


class ShellUIAdminGroupUpdateSerializer(serializers.Serializer):
    display_name = serializers.CharField(max_length=150)


class ShellUIAdminOAuthClientCreateSerializer(serializers.Serializer):
    social_app_id = serializers.IntegerField(min_value=1)
    is_active = serializers.BooleanField(required=False, default=True)


class ShellUIAdminOAuthClientUpdateSerializer(serializers.Serializer):
    social_app_id = serializers.IntegerField(
        required=False,
        min_value=1,
        help_text='Required when is_active is omitted.',
    )
    is_active = serializers.BooleanField(required=False, help_text='Required when social_app_id is omitted.')

    def validate(self, attrs: dict) -> dict:
        if not attrs:
            raise serializers.ValidationError('Provide at least one of: social_app_id, is_active.')
        return attrs


class ShellUIAdminOAuthSocialAppCreateSerializer(serializers.Serializer):
    docs_slug = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=128,
        help_text='Catalog provider slug, for example github. Required when provider is omitted.',
    )
    provider = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=64,
        help_text='Same catalog slugs as docs_slug. Required when docs_slug is omitted.',
    )
    client_id = serializers.CharField(max_length=191)
    client_secret = serializers.CharField(max_length=191)
    tenant = serializers.CharField(required=False, allow_blank=True, max_length=255)
    extra_settings = serializers.DictField(required=False, allow_empty=True)

    def validate(self, attrs: dict) -> dict:
        slug = str(attrs.get('docs_slug') or attrs.get('provider') or '').strip().lower()
        if not slug:
            raise serializers.ValidationError('Provide docs_slug (preferred) or provider.')
        attrs['docs_slug'] = slug
        return attrs


class ShellUIAdminOAuthSocialAppUpdateSerializer(serializers.Serializer):
    client_id = serializers.CharField(required=False, allow_blank=False, max_length=191)
    client_secret = serializers.CharField(required=False, allow_blank=False, max_length=191)
    tenant = serializers.CharField(required=False, allow_blank=True, max_length=255)
    extra_settings = serializers.DictField(required=False, allow_empty=True)

    def validate(self, attrs: dict) -> dict:
        if not attrs:
            raise serializers.ValidationError(
                'Provide at least one of: client_id, client_secret, tenant, extra_settings.'
            )
        return attrs


class ShellUIAdminOAuthRedirectCreateSerializer(serializers.Serializer):
    base_url = McpDestinationCharField(max_length=500)
    label = serializers.CharField(required=False, allow_blank=True, max_length=150)
    is_active = serializers.BooleanField(required=False, default=True)
    source = serializers.ChoiceField(
        choices=['manual', 'hosting'],
        required=False,
        default='manual',
        help_text='Who created the redirect: manual or hosting.',
    )


class ShellUIAdminOAuthRedirectUpdateSerializer(serializers.Serializer):
    base_url = McpDestinationCharField(
        required=False,
        allow_blank=False,
        max_length=500,
        help_text='Required when label and is_active are omitted.',
    )
    label = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=150,
        help_text='Required when base_url and is_active are omitted.',
    )
    is_active = serializers.BooleanField(
        required=False,
        help_text='Required when base_url and label are omitted.',
    )

    def validate(self, attrs: dict) -> dict:
        if not attrs:
            raise serializers.ValidationError('Provide at least one of: base_url, label, is_active.')
        return attrs


class ShellUIHostingOAuthRedirectSyncSerializer(serializers.Serializer):
    base_url = McpDestinationCharField(
        max_length=500,
        help_text='Redirect origin to sync, including scheme and host.',
    )
    label = serializers.CharField(required=False, allow_blank=True, max_length=150, help_text='Label stored on the redirect.')


class ShellUIHostingOAuthRedirectDeleteSerializer(serializers.Serializer):
    base_url = McpDestinationCharField(
        max_length=500,
        help_text='Redirect origin to remove, including scheme and host.',
    )


class ShellUIAdminSuccessfulLoginSerializer(serializers.Serializer):
    provider = serializers.CharField(help_text='Authentication provider slug.')
    total = serializers.IntegerField(help_text='Successful sign-ins recorded in this process.')


class ShellUIAdminStatsSerializer(serializers.Serializer):
    company_id = serializers.IntegerField(help_text='Company id from the caller access token.')
    users_total = serializers.IntegerField(help_text='Users linked to this company.')
    users_active = serializers.IntegerField(help_text='Company memberships with access enabled.')
    users_staff = serializers.IntegerField(help_text='Staff users linked to this company.')
    social_accounts_total = serializers.IntegerField(help_text='Linked OAuth social accounts for company users.')
    daily_active_users = serializers.IntegerField(help_text='Company users active since 00:00 today.')
    weekly_active_users = serializers.IntegerField(help_text='Company users active since Monday 00:00.')
    monthly_active_users = serializers.IntegerField(help_text='Company users active in the current month.')
    successful_logins = ShellUIAdminSuccessfulLoginSerializer(
        many=True,
        help_text='Successful sign-ins by provider since the current server process started.',
    )
