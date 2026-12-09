from django.urls import include, path

from apps.actions.event_log_views import (
    ShellUIAdminEventDetailView,
    ShellUIAdminEventListView,
    ShellUIAdminEventRetentionView,
    ShellUIAdminEventTypesView,
)
from apps.actions.scheduled_job_views import (
    ScheduledJobRunDetailView,
    ScheduledJobRunsView,
    ScheduledJobsView,
)

from .app_token_views import ShellUIAppTokenView
from .audience_views import ShellUIAdminUserAudienceView
from .invitation_views import (
    ShellUIAdminInvitationDetailView,
    ShellUIAdminInvitationRevokeView,
    ShellUIAdminInvitationView,
)
from .magic_link_views import ShellUIMagicLinkRequestView, ShellUIMagicLinkVerifyView
from .navigation_overlay import ShellUINavigationOverlayView
from .saml.views import (
    ShellUISAMLACSView,
    ShellUISAMLFinishACSView,
    ShellUISAMLLoginView,
    ShellUISAMLMetadataView,
    ShellUISAMLSLSView,
)
from .session_views import ShellUISessionListView, ShellUISessionRevokeView
from .views import (
    ShellUIAdminGroupDetailView,
    ShellUIAdminGroupListView,
    ShellUIAdminOAuthClientDetailView,
    ShellUIAdminOAuthClientListView,
    ShellUIAdminOAuthRedirectDetailView,
    ShellUIAdminOAuthRedirectListView,
    ShellUIAdminOAuthProviderCatalogView,
    ShellUIAdminOAuthSocialAppDetailView,
    ShellUIAdminOAuthSocialAppListView,
    ShellUIHostingOAuthRedirectSyncView,
    ShellUIAdminAuthMethodsView,
    ShellUIAdminScimStatusView,
    ShellUIAdminScimTokenListCreateView,
    ShellUIAdminScimTokenRevokeView,
    ShellUIAdminStatsView,
    ShellUIPersonalAccessTokenListCreateView,
    ShellUIPersonalAccessTokenRevokeView,
    ShellUIAdminUserDetailView,
    ShellUIAdminUserListView,
    ShellUIAuthSettingsView,
    ShellUIAuthorizeView,
    ShellUILogoutView,
    ShellUIOAuthExchangeView,
    ShellUIOAuthSessionView,
    ShellUIOAuthCallbackView,
    ShellUIOAuthConfirmView,
    ShellUIPreferenceView,
    ShellUITokenView,
    ShellUIUserView,
    SocialAuthorizeView,
    SocialLoginView,
)

urlpatterns = [
    path('settings', ShellUIAuthSettingsView.as_view(), name='shellui-settings'),
    path('magic-link/request', ShellUIMagicLinkRequestView.as_view(), name='shellui-magic-link-request'),
    path('magic-link/verify', ShellUIMagicLinkVerifyView.as_view(), name='shellui-magic-link-verify'),
    path('authorize', ShellUIAuthorizeView.as_view(), name='shellui-authorize'),
    path('oauth/callback', ShellUIOAuthCallbackView.as_view(), name='shellui-oauth-callback'),
    path('oauth/confirm', ShellUIOAuthConfirmView.as_view(), name='shellui-oauth-confirm'),
    path('oauth/exchange', ShellUIOAuthExchangeView.as_view(), name='shellui-oauth-exchange'),
    path('oauth/session', ShellUIOAuthSessionView.as_view(), name='shellui-oauth-session'),
    path('token', ShellUITokenView.as_view(), name='shellui-token'),
    path('app-token', ShellUIAppTokenView.as_view(), name='shellui-app-token'),
    path('logout', ShellUILogoutView.as_view(), name='shellui-logout'),
    path('sessions', ShellUISessionListView.as_view(), name='shellui-sessions'),
    path('sessions/<uuid:session_id>/revoke', ShellUISessionRevokeView.as_view(), name='shellui-session-revoke'),
    path('user', ShellUIUserView.as_view(), name='shellui-user'),
    path('stats', ShellUIAdminStatsView.as_view(), name='shellui-admin-stats'),
    path('groups', ShellUIAdminGroupListView.as_view(), name='shellui-admin-groups'),
    path('groups/<int:pk>', ShellUIAdminGroupDetailView.as_view(), name='shellui-admin-group-detail'),
    path('users', ShellUIAdminUserListView.as_view(), name='shellui-admin-users'),
    path('users/audience', ShellUIAdminUserAudienceView.as_view(), name='shellui-admin-users-audience'),
    path('events', ShellUIAdminEventListView.as_view(), name='shellui-admin-events'),
    path('events/types', ShellUIAdminEventTypesView.as_view(), name='shellui-admin-event-types'),
    path('events/retention', ShellUIAdminEventRetentionView.as_view(), name='shellui-admin-event-retention'),
    path('events/<int:pk>', ShellUIAdminEventDetailView.as_view(), name='shellui-admin-event-detail'),
    path('oauth-clients', ShellUIAdminOAuthClientListView.as_view(), name='shellui-admin-oauth-clients'),
    path('oauth-clients/<int:pk>', ShellUIAdminOAuthClientDetailView.as_view(), name='shellui-admin-oauth-client-detail'),
    path('oauth-redirects', ShellUIAdminOAuthRedirectListView.as_view(), name='shellui-admin-oauth-redirects'),
    path(
        'oauth-redirects/<int:pk>',
        ShellUIAdminOAuthRedirectDetailView.as_view(),
        name='shellui-admin-oauth-redirect-detail',
    ),
    path(
        'hosting-oauth-redirects',
        ShellUIHostingOAuthRedirectSyncView.as_view(),
        name='shellui-hosting-oauth-redirects',
    ),
    path(
        'oauth-provider-catalog',
        ShellUIAdminOAuthProviderCatalogView.as_view(),
        name='shellui-admin-oauth-provider-catalog',
    ),
    path('oauth-social-apps', ShellUIAdminOAuthSocialAppListView.as_view(), name='shellui-admin-oauth-social-apps'),
    path('oauth-social-apps/<int:pk>', ShellUIAdminOAuthSocialAppDetailView.as_view(), name='shellui-admin-oauth-social-app-detail'),
    path(
        'personal-access-tokens/<uuid:key_id>/revoke',
        ShellUIPersonalAccessTokenRevokeView.as_view(),
        name='shellui-personal-access-token-revoke',
    ),
    path(
        'personal-access-tokens',
        ShellUIPersonalAccessTokenListCreateView.as_view(),
        name='shellui-personal-access-tokens',
    ),
    path('actions/', include('apps.actions.urls')),
    path('scheduled-jobs', ScheduledJobsView.as_view(), name='shellui-admin-scheduled-jobs'),
    path(
        'scheduled-jobs/runs/<int:pk>',
        ScheduledJobRunDetailView.as_view(),
        name='shellui-admin-scheduled-job-run-detail',
    ),
    path(
        'scheduled-jobs/<str:job>/runs',
        ScheduledJobRunsView.as_view(),
        name='shellui-admin-scheduled-job-runs',
    ),
    path('auth-methods', ShellUIAdminAuthMethodsView.as_view(), name='shellui-admin-auth-methods'),
    path('scim', ShellUIAdminScimStatusView.as_view(), name='shellui-admin-scim-status'),
    path(
        'scim/tokens/<uuid:token_id>/revoke',
        ShellUIAdminScimTokenRevokeView.as_view(),
        name='shellui-admin-scim-token-revoke',
    ),
    path('scim/tokens', ShellUIAdminScimTokenListCreateView.as_view(), name='shellui-admin-scim-tokens'),
    path('users/<int:pk>', ShellUIAdminUserDetailView.as_view(), name='shellui-admin-user-detail'),
    path('invitations', ShellUIAdminInvitationView.as_view(), name='shellui-admin-invitations'),
    path(
        'invitations/<int:pk>',
        ShellUIAdminInvitationDetailView.as_view(),
        name='shellui-admin-invitation-detail',
    ),
    path(
        'invitations/<int:pk>/revoke',
        ShellUIAdminInvitationRevokeView.as_view(),
        name='shellui-admin-invitation-revoke',
    ),
    path('preferences', ShellUIPreferenceView.as_view(), name='shellui-preferences'),
    path(
        'navigation-overlay',
        ShellUINavigationOverlayView.as_view(),
        name='shellui-navigation-overlay',
    ),
    path('providers/<str:provider>/authorize/', SocialAuthorizeView.as_view(), name='social-authorize'),
    path('providers/<str:provider>/login/', SocialLoginView.as_view(), name='social-login'),
    path(
        'saml/<str:organization_slug>/metadata/',
        ShellUISAMLMetadataView.as_view(),
        name='shellui-saml-metadata',
    ),
    path(
        'saml/<str:organization_slug>/acs/',
        ShellUISAMLACSView.as_view(),
        name='shellui-saml-acs',
    ),
    path(
        'saml/<str:organization_slug>/acs/finish/',
        ShellUISAMLFinishACSView.as_view(),
        name='shellui-saml-finish-acs',
    ),
    path(
        'saml/<str:organization_slug>/login/',
        ShellUISAMLLoginView.as_view(),
        name='shellui-saml-login',
    ),
    path(
        'saml/<str:organization_slug>/sls/',
        ShellUISAMLSLSView.as_view(),
        name='shellui-saml-sls',
    ),
]
