from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.agents.mcp_signin import is_company_member
from apps.authapi.models import PersonalAccessToken, RefreshTokenSession
from apps.authapi.tests.test_navigation_overlay import _overlay
from apps.authapi.views import _issue_personal_access_token, _issue_shellui_tokens
from apps.companies.access import set_company_access
from apps.companies.models import Company

User = get_user_model()

OVERLAY_URL = '/api/v1/navigation-overlay'
USER_URL = '/api/v1/user'
PAT_URL = '/api/v1/personal-access-tokens'


@override_settings(
    ALLOWED_HOSTS=['testserver'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class DisabledOwnerForbiddenTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='Own Co', slug='own-co')
        self.owner = User.objects.create_user(username='owner', email='owner@own.com', password='x')
        self.company.owners.add(self.owner)
        set_company_access(self.company, self.owner, enabled=False)
        self.client.force_authenticate(user=self.owner)

    def test_deprovisioned_owner_cannot_call_scim_admin(self):
        response = self.client.get(f'/api/v1/scim?company_id={self.company.pk}')
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.data['error'], 'Forbidden for this company.')


@override_settings(
    ALLOWED_HOSTS=['testserver'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class DisabledOwnerTokenTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='Token Co', slug='token-co')
        self.owner = User.objects.create_user(username='token-owner', email='owner@token.co', password='x')
        self.company.owners.add(self.owner)
        set_company_access(self.company, self.owner, enabled=True)

    def test_owner_without_a_membership_row_is_still_a_member(self):
        bare = User.objects.create_user(username='bare-owner', email='bare@token.co', password='x')
        self.company.owners.add(bare)
        self.assertFalse(self.company.memberships.filter(user=bare).exists())
        self.assertTrue(is_company_member(self.company, bare))

    def test_disabling_an_owner_revokes_a_write_personal_access_token(self):
        row, secret = _issue_personal_access_token(
            self.owner,
            self.company,
            read_only=False,
            name='write',
        )
        auth = {'HTTP_AUTHORIZATION': f'Bearer {secret}'}
        self.assertEqual(self.client.get(OVERLAY_URL, **auth).status_code, 200)
        self.assertEqual(self.client.get(USER_URL, **auth).status_code, 200)

        set_company_access(self.company, self.owner, enabled=False)

        row.refresh_from_db()
        self.assertIsNotNone(row.revoked_at)
        overlay = self.client.get(OVERLAY_URL, **auth)
        user = self.client.get(USER_URL, **auth)
        minted = self.client.post(PAT_URL, {'name': 'again'}, format='json', **auth)
        self.assertEqual(overlay.status_code, 403, overlay.content)
        self.assertEqual(user.status_code, 403, user.content)
        self.assertEqual(minted.status_code, 403, minted.content)
        self.assertEqual(overlay.data['error'], 'Forbidden for this company.')
        self.assertEqual(user.data['error'], 'Forbidden for this company.')
        self.assertEqual(minted.data['error'], 'Forbidden for this company.')
        self.assertFalse(
            PersonalAccessToken.objects.filter(
                user=self.owner,
                company=self.company,
                revoked_at__isnull=True,
            ).exists()
        )

    def test_shell_access_token_cannot_put_overlay_after_disable(self):
        access = _issue_shellui_tokens(self.owner, company=self.company)['access_token']
        set_company_access(self.company, self.owner, enabled=False)
        response = self.client.put(
            OVERLAY_URL,
            _overlay(),
            format='json',
            HTTP_AUTHORIZATION=f'Bearer {access}',
        )
        self.assertEqual(response.status_code, 403, response.content)
        self.assertEqual(response.data['error'], 'Forbidden for this company.')
        self.assertFalse(
            RefreshTokenSession.objects.filter(
                user=self.owner,
                company=self.company,
                revoked_at__isnull=True,
            ).exists()
        )
