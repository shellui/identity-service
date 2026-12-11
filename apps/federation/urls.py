from django.urls import path

from apps.federation.backchannel import BackchannelLogoutView
from apps.federation.oidc_login import oauth_authorize
from apps.federation.provider import TokenView, UserInfoView
from apps.agents.provisioning_views import ProvisioningGlobalAgentRevokeView
from apps.federation.provisioning import (
    ProvisioningCompaniesView,
    ProvisioningCompanyInvitationView,
    ProvisioningCompanyInvitationsView,
    ProvisioningCompanyMembersView,
    ProvisioningCompanyMemberView,
    ProvisioningCompanyView,
    ProvisioningLimitsView,
    ProvisioningTransferOwnershipView,
)
from apps.federation.relying import SilentSignInView, UpstreamCallbackView

urlpatterns = [
    path('authorize', oauth_authorize, name='federation-authorize'),
    path('token', TokenView.as_view(), name='federation-token'),
    path('userinfo', UserInfoView.as_view(), name='federation-userinfo'),
    path('backchannel-logout', BackchannelLogoutView.as_view(), name='federation-backchannel-logout'),
    path('silent-signin', SilentSignInView.as_view(), name='federation-silent-signin'),
    path('upstream-callback', UpstreamCallbackView.as_view(), name='federation-upstream-callback'),
]

provisioning_urlpatterns = [
    path('companies', ProvisioningCompaniesView.as_view(), name='federation-provisioning-companies'),
    path('companies/<int:company_id>', ProvisioningCompanyView.as_view(), name='federation-provisioning-company'),
    path(
        'companies/<int:company_id>/invitations',
        ProvisioningCompanyInvitationsView.as_view(),
        name='federation-provisioning-invitations',
    ),
    path(
        'companies/<int:company_id>/invitations/<str:email>',
        ProvisioningCompanyInvitationView.as_view(),
        name='federation-provisioning-invitation',
    ),
    path(
        'companies/<int:company_id>/members',
        ProvisioningCompanyMembersView.as_view(),
        name='federation-provisioning-members',
    ),
    path(
        'companies/<int:company_id>/members/<str:global_subject>',
        ProvisioningCompanyMemberView.as_view(),
        name='federation-provisioning-member',
    ),
    path(
        'companies/<int:company_id>/transfer-ownership',
        ProvisioningTransferOwnershipView.as_view(),
        name='federation-provisioning-transfer-ownership',
    ),
    path(
        'companies/<int:company_id>/limits',
        ProvisioningLimitsView.as_view(),
        name='federation-provisioning-limits',
    ),
    path(
        'global-agents/revoke',
        ProvisioningGlobalAgentRevokeView.as_view(),
        name='federation-provisioning-global-agent-revoke',
    ),
]
