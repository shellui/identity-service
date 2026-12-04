from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from apps.agents.mcp_signin import is_company_member
from apps.authapi.models import PersonalAccessToken, RefreshTokenSession
from apps.authapi.tests.test_navigation_overlay import _overlay
from apps.authapi.views import _issue_personal_access_token, _issue_shellui_tokens
from apps.companies.access import is_company_access_enabled, set_company_access
from apps.companies.models import Company, CompanyMembership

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
        self.assertEqual(overlay.status_code, 401, overlay.content)
        self.assertEqual(user.status_code, 401, user.content)
        self.assertEqual(minted.status_code, 401, minted.content)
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


def _shell(user, company):
    return _issue_shellui_tokens(user, company=company)


def _bearer(token):
    return {'HTTP_AUTHORIZATION': f'Bearer {token}'}


@override_settings(
    ALLOWED_HOSTS=['testserver'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class DisabledCompanyApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='Api Co', slug='api-co')
        self.owner = User.objects.create_user(username='api-owner', email='owner@api.co', password='x')
        self.member = User.objects.create_user(username='api-member', email='member@api.co', password='x')
        self.company.owners.add(self.owner)
        set_company_access(self.company, self.owner, enabled=True)
        set_company_access(self.company, self.member, enabled=True)

    def _refuse_company_api(self, auth):
        listed = self.client.get('/api/v1/companies/', **auth)
        self.assertEqual(listed.status_code, 200, listed.content)
        self.assertNotIn(self.company.pk, [row['id'] for row in listed.data])
        detail = self.client.get(f'/api/v1/companies/{self.company.pk}/', **auth)
        self.assertEqual(detail.status_code, 404, detail.content)
        patched = self.client.patch(
            f'/api/v1/companies/{self.company.pk}/',
            {'name': 'Taken'},
            format='json',
            **auth,
        )
        self.assertEqual(patched.status_code, 404, patched.content)
        replaced = self.client.put(
            f'/api/v1/companies/{self.company.pk}/',
            {'name': 'Taken'},
            format='json',
            **auth,
        )
        self.assertEqual(replaced.status_code, 404, replaced.content)
        with override_settings(SHELLUI_INSTANCE_ROLE='region'):
            plan = self.client.get(f'/api/v1/companies/{self.company.pk}/plan', **auth)
        self.assertEqual(plan.status_code, 404, plan.content)
        self.company.refresh_from_db()
        self.assertEqual(self.company.name, 'Api Co')

    def test_disabled_owner_shell_token_cannot_use_the_companies_api(self):
        auth = _bearer(_shell(self.owner, self.company)['access_token'])
        self.assertEqual(self.client.get(f'/api/v1/companies/{self.company.pk}/', **auth).status_code, 200)
        set_company_access(self.company, self.owner, enabled=False)
        self._refuse_company_api(auth)

    def test_disabled_member_shell_token_cannot_use_the_companies_api(self):
        auth = _bearer(_shell(self.member, self.company)['access_token'])
        self.assertEqual(self.client.get(f'/api/v1/companies/{self.company.pk}/', **auth).status_code, 200)
        set_company_access(self.company, self.member, enabled=False)
        self._refuse_company_api(auth)

    def test_owner_without_a_membership_row_can_update_the_company(self):
        bare = User.objects.create_user(username='bare-api', email='bare@api.co', password='x')
        self.company.owners.add(bare)
        self.assertFalse(CompanyMembership.objects.filter(company=self.company, user=bare).exists())
        auth = _bearer(_shell(bare, self.company)['access_token'])
        detail = self.client.get(f'/api/v1/companies/{self.company.pk}/', **auth)
        self.assertEqual(detail.status_code, 200, detail.content)
        renamed = self.client.patch(
            f'/api/v1/companies/{self.company.pk}/',
            {'name': 'Renamed'},
            format='json',
            **auth,
        )
        self.assertEqual(renamed.status_code, 200, renamed.content)
        self.company.refresh_from_db()
        self.assertEqual(self.company.name, 'Renamed')


@override_settings(
    ALLOWED_HOSTS=['testserver'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class DisabledAccessRevocationTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='Revoke Co', slug='revoke-co')
        self.other = Company.objects.create(name='Other Co', slug='revoke-other')
        self.owner = User.objects.create_user(username='revoke-owner', email='owner@revoke.co', password='x')
        self.company.owners.add(self.owner)
        self.other.owners.add(self.owner)
        set_company_access(self.company, self.owner, enabled=True)
        set_company_access(self.other, self.owner, enabled=True)

    def test_disabling_one_company_leaves_the_other_company_usable(self):
        home = _shell(self.owner, self.company)
        away = _shell(self.owner, self.other)
        _home_pat, home_secret = _issue_personal_access_token(
            self.owner, self.company, read_only=False, name='home'
        )
        _away_pat, away_secret = _issue_personal_access_token(
            self.owner, self.other, read_only=False, name='away'
        )
        set_company_access(self.company, self.owner, enabled=False)

        home_refresh = self.client.post(
            '/api/v1/token?grant_type=refresh_token',
            {'refresh_token': home['refresh_token']},
            format='json',
        )
        self.assertEqual(home_refresh.status_code, 401, home_refresh.content)
        self.assertEqual(
            self.client.get('/api/v1/user', **_bearer(home_secret)).status_code,
            401,
        )
        away_refresh = self.client.post(
            '/api/v1/token?grant_type=refresh_token',
            {'refresh_token': away['refresh_token']},
            format='json',
        )
        self.assertEqual(away_refresh.status_code, 200, away_refresh.content)
        self.assertEqual(self.client.get('/api/v1/user', **_bearer(away_secret)).status_code, 200)

    def test_re_enabling_does_not_restore_revoked_tokens(self):
        issued = _shell(self.owner, self.company)
        _pat, secret = _issue_personal_access_token(
            self.owner, self.company, read_only=False, name='write'
        )
        set_company_access(self.company, self.owner, enabled=False)
        set_company_access(self.company, self.owner, enabled=True)
        refresh = self.client.post(
            '/api/v1/token?grant_type=refresh_token',
            {'refresh_token': issued['refresh_token']},
            format='json',
        )
        self.assertEqual(refresh.status_code, 401, refresh.content)
        self.assertEqual(self.client.get('/api/v1/user', **_bearer(secret)).status_code, 401)

    def test_disabling_an_owner_with_no_membership_row_revokes_tokens(self):
        bare = User.objects.create_user(username='bare-revoke', email='bare@revoke.co', password='x')
        self.company.owners.add(bare)
        issued = _shell(bare, self.company)
        pat, _secret = _issue_personal_access_token(bare, self.company, read_only=False, name='bare')
        self.assertFalse(CompanyMembership.objects.filter(company=self.company, user=bare).exists())
        set_company_access(self.company, bare, enabled=False)
        pat.refresh_from_db()
        self.assertIsNotNone(pat.revoked_at)
        refresh = self.client.post(
            '/api/v1/token?grant_type=refresh_token',
            {'refresh_token': issued['refresh_token']},
            format='json',
        )
        self.assertEqual(refresh.status_code, 401, refresh.content)

    def test_django_admin_disable_revokes_tokens(self):
        issued = _shell(self.owner, self.company)
        pat, _secret = _issue_personal_access_token(
            self.owner, self.company, read_only=False, name='admin'
        )
        staff = User.objects.create_superuser(username='revoke-staff', email='staff@revoke.co', password='secret')
        admin = Client()
        admin.force_login(staff)
        membership = CompanyMembership.objects.get(company=self.company, user=self.owner)
        response = admin.post(
            reverse('admin:companies_companymembership_change', args=[membership.pk]),
            {'company': self.company.pk, 'user': self.owner.pk},
        )
        self.assertEqual(response.status_code, 302, response.content)
        membership.refresh_from_db()
        self.assertFalse(membership.is_enabled)
        pat.refresh_from_db()
        self.assertIsNotNone(pat.revoked_at)
        refresh = self.client.post(
            '/api/v1/token?grant_type=refresh_token',
            {'refresh_token': issued['refresh_token']},
            format='json',
        )
        self.assertEqual(refresh.status_code, 401, refresh.content)

    def test_refresh_does_not_mint_a_session_when_access_is_already_off(self):
        issued = _shell(self.owner, self.company)
        CompanyMembership.objects.filter(company=self.company, user=self.owner).update(is_enabled=False)
        before = set(
            RefreshTokenSession.objects.filter(
                user=self.owner, company=self.company, revoked_at__isnull=True
            ).values_list('pk', flat=True)
        )
        response = self.client.post(
            '/api/v1/token?grant_type=refresh_token',
            {'refresh_token': issued['refresh_token']},
            format='json',
        )
        self.assertEqual(response.status_code, 403, response.content)
        self.assertEqual(response.data['error_code'], 'access_pending')
        after = set(
            RefreshTokenSession.objects.filter(
                user=self.owner, company=self.company, revoked_at__isnull=True
            ).values_list('pk', flat=True)
        )
        self.assertEqual(after, before)


@override_settings(
    ALLOWED_HOSTS=['testserver'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class LastEnabledOwnerTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='Last Co', slug='last-co')
        self.owner = User.objects.create_user(username='last-owner', email='owner@last.co', password='x')
        self.staff = User.objects.create_user(
            username='last-staff', email='staff@last.co', password='x', is_staff=True
        )
        self.company.owners.add(self.owner)
        set_company_access(self.company, self.owner, enabled=True)
        set_company_access(self.company, self.staff, enabled=True)
        self.owner_auth = _bearer(_shell(self.owner, self.company)['access_token'])
        self.staff_auth = _bearer(_shell(self.staff, self.company)['access_token'])

    def _disable(self, auth, user):
        return self.client.put(
            f'/api/v1/users/{user.pk}?company_id={self.company.pk}',
            {'is_active': False},
            format='json',
            **auth,
        )

    def test_staff_and_the_owner_cannot_disable_the_last_enabled_owner(self):
        for auth in (self.staff_auth, self.owner_auth):
            with self.subTest(auth=auth):
                response = self._disable(auth, self.owner)
                self.assertEqual(response.status_code, 409, response.content)
                self.assertEqual(response.data['error_code'], 'last_enabled_owner')
                self.assertTrue(is_company_access_enabled(self.company, self.owner))

    def test_staff_can_disable_an_owner_when_another_enabled_owner_remains(self):
        other = User.objects.create_user(username='last-other', email='other@last.co', password='x')
        self.company.owners.add(other)
        set_company_access(self.company, other, enabled=True)
        response = self._disable(self.staff_auth, self.owner)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertFalse(is_company_access_enabled(self.company, self.owner))
        refused = self._disable(self.staff_auth, other)
        self.assertEqual(refused.status_code, 409, refused.content)
        self.assertEqual(refused.data['error_code'], 'last_enabled_owner')
        self.assertTrue(is_company_access_enabled(self.company, other))
