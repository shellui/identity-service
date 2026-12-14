"""Logout returns immediately. The Celery task posts, retries, and rewrites mapped URLs."""

from __future__ import annotations

from unittest.mock import patch

import requests
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpResponse
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

from apps.authapi.views import _issue_shellui_tokens
from apps.companies.access import set_company_access
from apps.companies.models import Company
from apps.federation.backchannel import LOGOUT_EVENT, logout_post_url
from apps.federation.parsing import parse_oidc_clients, parse_region_internal_urls
from apps.federation.session import session_ids, set_cookie
from apps.federation.tasks import LOGOUT_RETRY_DELAYS, send_backchannel_logout_task
from apps.federation.tests.test_federation import _CryptoMixin
from apps.federation.tests.test_staff_revoked_logout import _client, _payload
from config.celery import app as celery_app

User = get_user_model()

EU_URI = 'https://id.eu.shellui.com/oauth/backchannel-logout'
US_URI = 'https://id.us.shellui.com/oauth/backchannel-logout'
OTHER_URI = 'https://saas.example/admin/sso/backchannel/'
REGION_MAP = (
    'https://id.eu.shellui.com=http://identity-eu:8000, '
    'https://id.us.shellui.com=http://identity-us:8000'
)


class RegionInternalUrlTests(SimpleTestCase):
    def test_parses_public_to_internal_pairs(self):
        self.assertEqual(
            parse_region_internal_urls(REGION_MAP),
            (
                ('https://id.eu.shellui.com', 'http://identity-eu:8000'),
                ('https://id.us.shellui.com', 'http://identity-us:8000'),
            ),
        )
        self.assertEqual(parse_region_internal_urls(''), ())
        self.assertEqual(parse_region_internal_urls(' , '), ())

    def test_rejects_a_path_a_missing_pair_and_a_duplicate(self):
        with self.assertRaises(ImproperlyConfigured):
            parse_region_internal_urls('https://id.eu.shellui.com/oauth=http://identity-eu:8000')
        with self.assertRaises(ImproperlyConfigured):
            parse_region_internal_urls('https://id.eu.shellui.com')
        with self.assertRaises(ImproperlyConfigured):
            parse_region_internal_urls(
                'https://id.eu.shellui.com=http://identity-eu:8000,'
                'https://id.eu.shellui.com=http://other:8000'
            )

    def test_configured_logout_uri_stays_https_only(self):
        with self.assertRaises(ImproperlyConfigured):
            parse_oidc_clients(
                '[{"client_id":"eu","client_secret":"s",'
                '"redirect_uris":["https://id.eu.shellui.com/cb"],'
                '"backchannel_logout_uri":"http://identity-eu:8000/oauth/backchannel-logout"}]',
                allow_http=False,
            )

    def test_rewrite_keeps_path_and_query(self):
        mapping = parse_region_internal_urls(REGION_MAP)
        with override_settings(GLOBAL_REGION_INTERNAL_URLS=mapping):
            self.assertEqual(
                logout_post_url(f'{EU_URI}?keep=1'),
                'http://identity-eu:8000/oauth/backchannel-logout?keep=1',
            )
            self.assertEqual(
                logout_post_url('https://ID.US.shellui.com/oauth/backchannel-logout'),
                'http://identity-us:8000/oauth/backchannel-logout',
            )

    def test_unmapped_and_lookalike_hosts_are_unchanged(self):
        with override_settings(GLOBAL_REGION_INTERNAL_URLS=parse_region_internal_urls(REGION_MAP)):
            self.assertEqual(logout_post_url(OTHER_URI), OTHER_URI)
            lookalike = 'https://id.eu.shellui.com.evil/oauth/backchannel-logout'
            self.assertEqual(logout_post_url(lookalike), lookalike)
        with override_settings(GLOBAL_REGION_INTERNAL_URLS=()):
            self.assertEqual(logout_post_url(EU_URI), EU_URI)


class BackchannelDeliveryTests(_CryptoMixin, TestCase):
    def setUp(self):
        self._enable(
            OIDC_CLIENTS=[
                _client('eu', EU_URI, staff=False),
                _client('other', OTHER_URI, staff=False),
            ],
        )
        self.company = Company.objects.create(name='Logout Co', slug='logout-co-delivery')
        self.user = User.objects.create_user('logout-eu', 'logout-eu@shellui.test', 'pw')
        set_company_access(self.company, self.user, enabled=True)

    def _logout(self):
        tokens = _issue_shellui_tokens(self.user, company=self.company)
        response = APIClient().post(
            '/api/v1/logout',
            {'refresh_token': tokens['refresh_token']},
            HTTP_AUTHORIZATION=f'Bearer {tokens["access_token"]}',
            format='json',
        )
        return tokens, response

    @override_settings(CELERY_BROKER_URL='redis://broker:6379/9')
    @patch('apps.federation.backchannel.time.sleep')
    @patch('apps.federation.backchannel.requests.post')
    @patch('apps.federation.tasks.send_backchannel_logout_task.delay')
    def test_logout_enqueues_and_returns_without_the_network(self, delay, post, sleep):
        sid = set_cookie(HttpResponse(), self.user)
        tokens, response = self._logout()
        self.assertEqual(response.status_code, 200, getattr(response, 'data', None))
        self.assertEqual(response.data, {'success': True})
        post.assert_not_called()
        sleep.assert_not_called()
        delay.assert_called_once_with(self.user.pk, sid)
        self.assertEqual(session_ids(self.user.pk), [])
        self.assertIn('federation.send_backchannel_logout', celery_app.tasks)
        refresh = APIClient().post(
            '/api/v1/token?grant_type=refresh_token',
            {'refresh_token': tokens['refresh_token']},
            format='json',
        )
        self.assertEqual(refresh.status_code, 401)

    @override_settings(CELERY_BROKER_URL='redis://broker:6379/9')
    @patch('apps.federation.backchannel.time.sleep')
    @patch('apps.federation.tasks.send_backchannel_logout_task.delay', side_effect=RuntimeError('broker down'))
    @patch('apps.federation.backchannel.requests.post', side_effect=requests.ConnectionError('down'))
    def test_enqueue_failure_sends_once_without_retry(self, post, delay, sleep):
        with self.assertLogs('apps.federation.backchannel', level='ERROR'):
            _tokens, response = self._logout()
        self.assertEqual(response.status_code, 200, getattr(response, 'data', None))
        delay.assert_called_once()
        self.assertEqual(post.call_count, 2)
        sleep.assert_not_called()

    @patch('apps.federation.backchannel.time.sleep')
    @patch('apps.federation.backchannel.emit_backchannel_logout_sent')
    @patch('apps.federation.backchannel.requests.post')
    def test_non_2xx_is_not_delivered(self, post, emit, sleep):
        post.return_value.status_code = 500
        with override_settings(OIDC_CLIENTS=[_client('eu', EU_URI, staff=False)]):
            with self.assertLogs('apps.federation.backchannel', level='WARNING') as logs:
                send_backchannel_logout_task(self.user.pk, None)
        self.assertEqual(post.call_count, 1)
        sleep.assert_not_called()
        emit.assert_not_called()
        self.assertTrue(any('status=500' in line for line in logs.output))

    @patch('apps.federation.backchannel.time.sleep')
    @patch('apps.federation.backchannel.requests.post')
    def test_task_retries_on_failure_then_posts_the_same_token(self, post, sleep):
        post.side_effect = [requests.Timeout('slow'), requests.ConnectionError('down'), None]
        with override_settings(OIDC_CLIENTS=[_client('eu', EU_URI, staff=False)]):
            send_backchannel_logout_task(self.user.pk, 'sid-1')
        self.assertEqual(post.call_count, 3)
        self.assertEqual([call.args[0] for call in post.call_args_list], [EU_URI, EU_URI, EU_URI])
        self.assertEqual([call.args[0] for call in sleep.call_args_list], list(LOGOUT_RETRY_DELAYS[:2]))
        tokens = [call.kwargs['data']['logout_token'] for call in post.call_args_list]
        self.assertEqual(len(set(tokens)), 1)
        raw = _payload(tokens[-1])
        self.assertEqual(raw['events'], {LOGOUT_EVENT: {}})
        self.assertEqual(raw['sid'], 'sid-1')
        self.assertNotIn('reason', raw['events'][LOGOUT_EVENT])

    @patch('apps.federation.backchannel.time.sleep')
    @patch('apps.federation.backchannel.requests.post', side_effect=requests.ConnectionError('down'))
    def test_task_logs_when_retries_are_exhausted(self, post, sleep):
        with override_settings(OIDC_CLIENTS=[_client('eu', EU_URI, staff=False)]):
            with self.assertLogs('apps.federation.backchannel', level='WARNING'):
                send_backchannel_logout_task(self.user.pk, None)
        self.assertEqual(post.call_count, len(LOGOUT_RETRY_DELAYS) + 1)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], list(LOGOUT_RETRY_DELAYS))

    @patch('apps.federation.backchannel.requests.post')
    def test_task_posts_the_rewritten_url_and_leaves_an_unmapped_uri(self, post):
        clients = [
            _client('eu', f'{EU_URI}?keep=1', staff=False),
            _client('us', US_URI, staff=False),
            _client('other', OTHER_URI, staff=False),
        ]
        with override_settings(
            OIDC_CLIENTS=clients,
            GLOBAL_REGION_INTERNAL_URLS=parse_region_internal_urls(REGION_MAP),
        ):
            send_backchannel_logout_task(self.user.pk, None)
        self.assertEqual(
            {call.args[0] for call in post.call_args_list},
            {
                'http://identity-eu:8000/oauth/backchannel-logout?keep=1',
                'http://identity-us:8000/oauth/backchannel-logout',
                OTHER_URI,
            },
        )
        for call in post.call_args_list:
            raw = _payload(call.kwargs['data']['logout_token'])
            self.assertEqual(raw['events'], {LOGOUT_EVENT: {}})

    @patch('apps.federation.backchannel.requests.post')
    def test_task_skips_a_missing_user(self, post):
        send_backchannel_logout_task(self.user.pk + 1000, 'sid-1')
        post.assert_not_called()
