"""Query-count and write-on-read coverage for user listing and profile reads."""

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from apps.authapi.models import UserPreference
from apps.authapi.views import _issue_shellui_tokens
from apps.companies.access import set_company_access
from apps.companies.models import Company, CompanyGroup

User = get_user_model()

DEFAULT_PREFERENCES = {
    'themeName': 'default',
    'language': 'en',
    'region': 'UTC',
    'colorScheme': 'system',
}


def _write_statements(captured_queries) -> list[str]:
    writes = []
    for query in captured_queries:
        sql = query['sql'].lstrip()
        if not sql:
            continue
        verb = sql.split(None, 1)[0].upper()
        if verb in {'INSERT', 'UPDATE', 'DELETE'}:
            writes.append(sql)
    return writes


@override_settings(
    ALLOWED_HOSTS=['testserver'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class AdminUserListQueryTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = APIClient()
        self.company = Company.objects.create(name='List Co', slug='list-co')
        self.owner = User.objects.create_user(
            username='owner',
            email='owner@list.test',
            password='x',
        )
        set_company_access(self.company, self.owner, enabled=True)
        self.company.owners.add(self.owner)
        self.client.force_authenticate(user=self.owner)
        self.parent = CompanyGroup.objects.create(company=self.company, display_name='Parent')
        self.child = CompanyGroup.objects.create(company=self.company, display_name='Child')
        self.parent.member_groups.add(self.child)

    def _add_members(self, count: int, *, start: int = 0) -> list:
        users = []
        for index in range(start, start + count):
            user = User.objects.create_user(
                username=f'member{index}',
                email=f'member{index}@list.test',
                password='x',
            )
            set_company_access(self.company, user, enabled=True)
            self.child.members.add(user)
            if index % 2 == 0:
                UserPreference.objects.create(user=user, theme_name='dark', language='fr')
            users.append(user)
        return users

    def _list_url(self, page_size: int) -> str:
        return f'/api/v1/users?company_id={self.company.pk}&page_size={page_size}'

    def _get_list(self, page_size: int):
        return self.client.get(self._list_url(page_size))

    def test_query_count_stays_constant_as_user_count_grows(self):
        self._add_members(3)
        self._get_list(page_size=50)

        with CaptureQueriesContext(connection) as small:
            small_response = self._get_list(page_size=50)
        self.assertEqual(small_response.status_code, 200, small_response.data)
        self.assertEqual(small_response.data['count'], 4)

        self._add_members(9, start=3)
        with CaptureQueriesContext(connection) as large:
            large_response = self._get_list(page_size=50)
        self.assertEqual(large_response.status_code, 200, large_response.data)
        self.assertEqual(large_response.data['count'], 13)
        self.assertEqual(len(small.captured_queries), len(large.captured_queries))

        by_id = {row['id']: row for row in large_response.data['results']}
        member = by_id[User.objects.get(username='member0').pk]
        self.assertEqual(member['groups'], [
            {'id': self.child.pk, 'display_name': 'Child'},
            {'id': self.parent.pk, 'display_name': 'Parent'},
        ])
        self.assertEqual(member['user_metadata']['groups'], ['Child', 'Parent'])
        self.assertTrue(by_id[self.owner.pk]['is_company_owner'])
        self.assertFalse(member['is_company_owner'])

    def test_get_list_does_not_write_preferences(self):
        members = self._add_members(3)
        preference_count = UserPreference.objects.count()

        with CaptureQueriesContext(connection) as captured:
            response = self._get_list(page_size=20)

        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(_write_statements(captured.captured_queries), [])
        self.assertEqual(UserPreference.objects.count(), preference_count)
        self.assertFalse(UserPreference.objects.filter(user=self.owner).exists())
        self.assertFalse(UserPreference.objects.filter(user=members[1]).exists())

        by_id = {row['id']: row for row in response.data['results']}
        self.assertEqual(
            by_id[self.owner.pk]['user_metadata']['shelluiPreferences'],
            DEFAULT_PREFERENCES,
        )
        self.assertEqual(
            by_id[members[0].pk]['user_metadata']['shelluiPreferences'],
            {
                'themeName': 'dark',
                'language': 'fr',
                'region': 'UTC',
                'colorScheme': 'system',
            },
        )


@override_settings(
    ALLOWED_HOSTS=['testserver'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class UserProfileReadQueryTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = APIClient()
        self.company = Company.objects.create(name='Profile Co', slug='profile-co')
        self.user = User.objects.create_user(
            username='profile',
            email='profile@example.com',
            password='x',
        )
        set_company_access(self.company, self.user, enabled=True)
        tokens = _issue_shellui_tokens(self.user, company=self.company)
        self.auth = f'Bearer {tokens["access_token"]}'

    def test_get_user_returns_default_preferences_without_writing(self):
        self.assertFalse(UserPreference.objects.filter(user=self.user).exists())

        with CaptureQueriesContext(connection) as captured:
            response = self.client.get('/api/v1/user', HTTP_AUTHORIZATION=self.auth)

        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(
            response.data['user_metadata']['shelluiPreferences'],
            DEFAULT_PREFERENCES,
        )
        self.assertEqual(_write_statements(captured.captured_queries), [])
        self.assertFalse(UserPreference.objects.filter(user=self.user).exists())

    def test_get_user_returns_saved_preferences(self):
        UserPreference.objects.create(
            user=self.user,
            theme_name='contrast',
            language='fr',
            region='Europe/Paris',
            color_scheme='dark',
        )

        response = self.client.get('/api/v1/user', HTTP_AUTHORIZATION=self.auth)

        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(
            response.data['user_metadata']['shelluiPreferences'],
            {
                'themeName': 'contrast',
                'language': 'fr',
                'region': 'Europe/Paris',
                'colorScheme': 'dark',
            },
        )
