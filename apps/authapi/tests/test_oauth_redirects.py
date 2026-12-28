from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from allauth.socialaccount.models import SocialApp
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.authapi.oauth import OAuthTokenBundle
from apps.authapi.oauth_state import (
    OAUTH_STATE_NONCE_COOKIE,
    build_oauth_state,
    parse_oauth_state,
)
from apps.authapi.models import OAuthSessionDeliveryCode
from apps.authapi.tests.pkce_constants import CHALLENGE, PKCE_BODY, VERIFIER
from apps.companies.access import set_company_access
from apps.companies.models import Company, CompanyOAuthClient, CompanyOAuthRedirect

User = get_user_model()


class OAuthStateTests(TestCase):
    def test_roundtrip(self):
        state, nonce = build_oauth_state(
            provider='github',
            redirect_to='http://127.0.0.1:9999/callback',
            company_id=42,
            company_oauth_client_id=7,
            client_timezone='Europe/Paris',
        )
        payload, err = parse_oauth_state(state)
        self.assertIsNone(err)
        assert payload is not None
        self.assertEqual(payload['provider'], 'github')
        self.assertEqual(payload['redirect_to'], 'http://127.0.0.1:9999/callback')
        self.assertEqual(payload['company_id'], 42)
        self.assertEqual(payload['company_oauth_client_id'], 7)
        self.assertEqual(payload['client_timezone'], 'Europe/Paris')
        self.assertEqual(payload['nonce'], nonce)

    def test_missing_state(self):
        payload, err = parse_oauth_state('')
        self.assertIsNone(payload)
        self.assertIn('Missing', err or '')

    def test_invalid_signature(self):
        payload, err = parse_oauth_state('not-a-valid-signed-state')
        self.assertIsNone(payload)
        self.assertIn('Invalid', err or '')


@override_settings(
    ALLOWED_HOSTS=['testserver', 'localhost', '127.0.0.1'],
    OAUTH_ALLOW_LOOPBACK_REDIRECTS=True,
    AUTH_RATE_LIMIT_ENABLED=False,
    OAUTH_TOKEN_DELIVERY='code',
    OAUTH_SKIP_CONFIRM_PROVIDERS=[],
)
class OAuthAuthorizeCallbackTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='OAuth Co', slug='oauth-co')
        self.app = SocialApp.objects.create(
            provider='github',
            name='GitHub Test',
            client_id='cid',
            secret='csecret',
        )
        self.oauth_client = CompanyOAuthClient.objects.create(
            company=self.company,
            social_app=self.app,
            is_active=True,
        )
        CompanyOAuthRedirect.objects.create(
            company=self.company,
            base_url='https://shell.example.com',
            is_active=True,
        )

    def _oauth_callback(self, state: str, *, code: str = 'auth-code'):
        payload, err = parse_oauth_state(state)
        self.assertIsNone(err)
        assert payload is not None
        self.client.cookies[OAUTH_STATE_NONCE_COOKIE] = payload['nonce']
        return self.client.get(
            '/api/v1/oauth/callback',
            {'code': code, 'state': state},
        )

    def test_authorize_uses_fixed_callback_and_signed_state(self):
        redirect_to = 'https://shell.example.com/login/callback'
        response = self.client.get(
            '/api/v1/authorize',
            {
                'provider': 'github',
                'company_id': self.company.id,
                'redirect_to': redirect_to,
                **PKCE_BODY,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn(OAUTH_STATE_NONCE_COOKIE, response.cookies)
        location = response['Location']
        parts = urlsplit(location)
        qs = parse_qs(parts.query)
        self.assertIn('state', qs)
        self.assertIn('redirect_uri', qs)
        redirect_uri = qs['redirect_uri'][0]
        self.assertTrue(redirect_uri.endswith('/api/v1/oauth/callback'))
        self.assertNotIn('?', redirect_uri.split('/api/v1/oauth/callback', 1)[-1] or '')
        payload, err = parse_oauth_state(qs['state'][0])
        self.assertIsNone(err)
        assert payload is not None
        self.assertEqual(payload['redirect_to'], redirect_to)
        self.assertEqual(payload['company_id'], self.company.id)
        self.assertEqual(payload['provider'], 'github')
        self.assertEqual(payload['code_challenge'], CHALLENGE)

    def test_authorize_rejects_non_allowlisted_redirect(self):
        response = self.client.get(
            '/api/v1/authorize',
            {
                'provider': 'github',
                'company_id': self.company.id,
                'redirect_to': 'https://evil.example.com/login/callback',
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_authorize_allows_loopback_without_allowlist_row(self):
        CompanyOAuthRedirect.objects.all().delete()
        response = self.client.get(
            '/api/v1/authorize',
            {
                'provider': 'github',
                'company_id': self.company.id,
                'redirect_to': 'http://127.0.0.1:8765/callback',
                **PKCE_BODY,
            },
        )
        self.assertEqual(response.status_code, 302)

    @override_settings(OAUTH_ALLOW_LOOPBACK_REDIRECTS=False, DEBUG=False)
    def test_authorize_rejects_loopback_when_disabled(self):
        CompanyOAuthRedirect.objects.all().delete()
        response = self.client.get(
            '/api/v1/authorize',
            {
                'provider': 'github',
                'company_id': self.company.id,
                'redirect_to': 'http://127.0.0.1:8765/callback',
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_authorize_without_provider_starts_the_only_enabled_method(self):
        redirect_to = 'http://127.0.0.1:8765/callback'
        response = self.client.get(
            '/api/v1/authorize',
            {
                'company_id': self.company.id,
                'redirect_to': redirect_to,
                **PKCE_BODY,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn(OAUTH_STATE_NONCE_COOKIE, response.cookies)
        location = response['Location']
        qs = parse_qs(urlsplit(location).query)
        self.assertIn('state', qs)
        payload, err = parse_oauth_state(qs['state'][0])
        self.assertIsNone(err)
        assert payload is not None
        self.assertEqual(payload['provider'], 'github')
        self.assertEqual(payload['redirect_to'], redirect_to)
        self.assertEqual(payload['code_challenge'], CHALLENGE)

    def test_authorize_without_provider_lists_all_enabled_methods(self):
        google_app = SocialApp.objects.create(
            provider='google',
            name='Google Test',
            client_id='gid',
            secret='gsecret',
        )
        CompanyOAuthClient.objects.create(
            company=self.company,
            social_app=google_app,
            is_active=True,
        )
        redirect_to = 'http://127.0.0.1:8765/callback'
        response = self.client.get(
            '/api/v1/authorize',
            {
                'company_id': self.company.id,
                'redirect_to': redirect_to,
                **PKCE_BODY,
            },
        )
        self.assertEqual(response.status_code, 200)
        content = response.content.decode('utf-8')
        self.assertIn('Continue with GitHub', content)
        self.assertIn('Continue with Google', content)
        self.assertIn('provider=google', content)
        self.assertIn('provider=github', content)

    def test_authorize_without_provider_rejects_non_allowlisted_redirect(self):
        response = self.client.get(
            '/api/v1/authorize',
            {
                'company_id': self.company.id,
                'redirect_to': 'https://evil.example.com/callback',
            },
        )
        self.assertEqual(response.status_code, 400)

    @patch(
        'apps.authapi.oauth_user._fetch_github_verified_primary_email',
        return_value=('octocat@example.com', True),
    )
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={'id': 1, 'login': 'octocat', 'email': 'octocat@example.com', 'name': 'Octo Cat'},
    )
    def test_callback_shows_confirm_then_issues_tokens_on_post(self, _userinfo, exchange, _gh_email):
        redirect_to = 'https://shell.example.com/login/callback'
        state, _nonce = build_oauth_state(
            provider='github',
            redirect_to=redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=self.oauth_client.id,
            code_challenge=CHALLENGE,
        )
        callback = self._oauth_callback(state)
        self.assertEqual(callback.status_code, 200)
        self.assertIn(b'Confirm your account', callback.content)
        self.assertIn(b'octocat@example.com', callback.content)
        self.assertIn(b'Sign-in methods', callback.content)
        self.assertIn(b'GitHub', callback.content)
        confirm_token = None
        for line in callback.content.decode('utf-8').splitlines():
            if 'name="confirm_token"' in line:
                start = line.find('value="') + len('value="')
                end = line.find('"', start)
                confirm_token = line[start:end]
                break
        self.assertTrue(confirm_token)
        confirmed = self.client.post('/api/v1/oauth/confirm', {'confirm_token': confirm_token})
        self.assertEqual(confirmed.status_code, 302)
        location = confirmed['Location']
        self.assertTrue(location.startswith(redirect_to))
        self.assertIn('shellui_auth_code=', location)
        self.assertNotIn('#access_token=', location)
        self.assertTrue(exchange.called)

        from urllib.parse import parse_qs, urlsplit

        auth_code = parse_qs(urlsplit(location).query)['shellui_auth_code'][0]
        stolen = self.client.post(
            '/api/v1/oauth/session',
            {'auth_code': auth_code, 'redirect_to': redirect_to},
            format='json',
            HTTP_ORIGIN='https://shell.example.com',
        )
        self.assertEqual(stolen.status_code, 400)
        self.assertEqual(stolen.data['error_code'], 'pkce_required')
        self.assertIsNone(OAuthSessionDeliveryCode.objects.get(code=auth_code).redeemed_at)
        no_origin = self.client.post(
            '/api/v1/oauth/session',
            {'auth_code': auth_code, 'redirect_to': redirect_to, 'code_verifier': VERIFIER},
            format='json',
        )
        self.assertEqual(no_origin.status_code, 400)
        self.assertIn('Origin is required', no_origin.data['error'])
        self.assertIsNone(OAuthSessionDeliveryCode.objects.get(code=auth_code).redeemed_at)
        session = self.client.post(
            '/api/v1/oauth/session',
            {'auth_code': auth_code, 'redirect_to': redirect_to, 'code_verifier': VERIFIER},
            format='json',
            HTTP_ORIGIN='https://shell.example.com',
        )
        self.assertEqual(session.status_code, 200, session.data)
        self.assertIn('access_token', session.data)
        self.assertIn('refresh_token', session.data)

    @override_settings(OAUTH_TOKEN_DELIVERY='fragment')
    @patch(
        'apps.authapi.oauth_user._fetch_github_verified_primary_email',
        return_value=('legacy@example.com', True),
    )
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={'id': 1, 'login': 'legacy', 'email': 'legacy@example.com', 'name': 'Legacy User'},
    )
    def test_callback_fragment_delivery_without_pkce_is_refused(self, _userinfo, exchange, _gh_email):
        redirect_to = 'https://shell.example.com/login/callback'
        state, _nonce = build_oauth_state(
            provider='github',
            redirect_to=redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=self.oauth_client.id,
            token_delivery='fragment',
        )
        callback = self._oauth_callback(state)
        confirm_token = None
        for line in callback.content.decode('utf-8').splitlines():
            if 'name="confirm_token"' in line:
                start = line.find('value="') + len('value="')
                end = line.find('"', start)
                confirm_token = line[start:end]
                break
        confirmed = self.client.post('/api/v1/oauth/confirm', {'confirm_token': confirm_token})
        self.assertEqual(confirmed.status_code, 302)
        location = confirmed['Location']
        # #99: fragment delivery without PKCE must not leak tokens in the URL.
        self.assertNotIn('#', location)
        self.assertNotIn('access_token', location)
        self.assertNotIn('shellui_auth_code=', location)
        self.assertIn('pkce_required', location)
        self.assertTrue(exchange.called)

    def test_confirm_switch_redirects_to_authorize_with_switch_account(self):
        user = User.objects.create_user(
            username='switcher',
            email='switcher@example.com',
            password='x',
        )
        set_company_access(self.company, user, enabled=True)
        from apps.authapi.oauth_confirm import build_oauth_confirm_token

        token = build_oauth_confirm_token(
            user_id=user.id,
            company_id=self.company.id,
            provider='github',
            redirect_to='http://127.0.0.1:8765/callback',
            company_oauth_client_id=self.oauth_client.id,
        )
        response = self.client.get('/api/v1/oauth/confirm', {'action': 'switch', 'confirm_token': token})
        self.assertEqual(response.status_code, 302)
        location = response['Location']
        self.assertIn('/api/v1/authorize', location)
        self.assertIn('switch_account=1', location)

    def test_callback_invalid_state_returns_400(self):
        response = self.client.get(
            '/api/v1/oauth/callback',
            {'code': 'auth-code', 'state': 'bogus'},
        )
        self.assertEqual(response.status_code, 400)

    def _google_oauth_client(self):
        google_app = SocialApp.objects.create(
            provider='google',
            name='Google Test',
            client_id='gid',
            secret='gsecret',
            settings={'catalog_slug': 'google'},
        )
        return CompanyOAuthClient.objects.create(
            company=self.company,
            social_app=google_app,
            is_active=True,
        )

    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={
            'sub': 'google-sub',
            'email': 'google.user@example.com',
            'email_verified': True,
            'name': 'Google User',
        },
    )
    @override_settings(OAUTH_SKIP_CONFIRM_PROVIDERS=['google'])
    def test_google_callback_skips_confirm_when_configured(self, _userinfo, exchange):
        google_client = self._google_oauth_client()
        redirect_to = 'https://shell.example.com/login/callback'
        state, _nonce = build_oauth_state(
            provider='google',
            redirect_to=redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=google_client.id,
            code_challenge=CHALLENGE,
        )
        callback = self._oauth_callback(state)
        self.assertEqual(callback.status_code, 302)
        location = callback['Location']
        self.assertTrue(location.startswith(redirect_to))
        self.assertIn('shellui_auth_code=', location)
        self.assertTrue(exchange.called)

    @patch(
        'apps.authapi.oauth_user._fetch_github_verified_primary_email',
        return_value=('octocat@example.com', True),
    )
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={'id': 1, 'login': 'octocat', 'email': 'octocat@example.com', 'name': 'Octo Cat'},
    )
    def test_github_callback_still_shows_confirm(self, _userinfo, _exchange, _gh_email):
        redirect_to = 'https://shell.example.com/login/callback'
        state, _nonce = build_oauth_state(
            provider='github',
            redirect_to=redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=self.oauth_client.id,
        )
        callback = self._oauth_callback(state)
        self.assertEqual(callback.status_code, 200)
        self.assertIn(b'Confirm your account', callback.content)

    @override_settings(OAUTH_SKIP_CONFIRM_PROVIDERS=[])
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={
            'sub': 'google-sub',
            'email': 'google.user@example.com',
            'email_verified': True,
            'name': 'Google User',
        },
    )
    def test_empty_skip_list_google_shows_confirm(self, _userinfo, _exchange):
        google_client = self._google_oauth_client()
        redirect_to = 'https://shell.example.com/login/callback'
        state, _nonce = build_oauth_state(
            provider='google',
            redirect_to=redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=google_client.id,
        )
        callback = self._oauth_callback(state)
        self.assertEqual(callback.status_code, 200)
        self.assertIn(b'Confirm your account', callback.content)

    @override_settings(OAUTH_SKIP_CONFIRM_PROVIDERS=['googel'])
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={
            'sub': 'google-sub',
            'email': 'google.user@example.com',
            'email_verified': True,
            'name': 'Google User',
        },
    )
    def test_typo_in_skip_list_ignored(self, _userinfo, _exchange):
        google_client = self._google_oauth_client()
        redirect_to = 'https://shell.example.com/login/callback'
        state, _nonce = build_oauth_state(
            provider='google',
            redirect_to=redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=google_client.id,
        )
        callback = self._oauth_callback(state)
        self.assertEqual(callback.status_code, 200)
        self.assertIn(b'Confirm your account', callback.content)

    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={
            'sub': 'google-sub',
            'email': 'google.user@example.com',
            'email_verified': True,
            'name': 'Google User',
        },
    )
    def test_callback_rejects_missing_oauth_state_cookie(self, _userinfo, _exchange):
        redirect_to = 'https://shell.example.com/login/callback'
        google_client = self._google_oauth_client()
        state, _nonce = build_oauth_state(
            provider='google',
            redirect_to=redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=google_client.id,
        )
        callback = self.client.get(
            '/api/v1/oauth/callback',
            {'code': 'auth-code', 'state': state},
        )
        self.assertEqual(callback.status_code, 400)

    @override_settings(OAUTH_SKIP_CONFIRM_PROVIDERS=[])
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={
            'sub': 'google-sub',
            'email': 'google.user@example.com',
            'email_verified': True,
            'name': 'Google User',
        },
    )
    def test_callback_rejects_reused_oauth_state(self, _userinfo, _exchange):
        redirect_to = 'https://shell.example.com/login/callback'
        google_client = self._google_oauth_client()
        state, _nonce = build_oauth_state(
            provider='google',
            redirect_to=redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=google_client.id,
        )
        first = self._oauth_callback(state)
        self.assertEqual(first.status_code, 200)
        second = self._oauth_callback(state)
        self.assertEqual(second.status_code, 400)


class OAuthRedirectCrudTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='Redirect Co', slug='redirect-co')
        self.owner = User.objects.create_user(username='owner', email='owner@example.com', password='x')
        set_company_access(self.company, self.owner, enabled=True)
        self.company.owners.add(self.owner)
        self.company.members.add(self.owner)
        self.client.force_authenticate(user=self.owner)

    def test_create_list_delete_normalizes_origin(self):
        create = self.client.post(
            f'/api/v1/oauth-redirects?company_id={self.company.id}',
            {'base_url': 'https://App.Example.com/path', 'label': 'Prod shell'},
            format='json',
        )
        self.assertEqual(create.status_code, 201, create.data)
        self.assertEqual(create.data['base_url'], 'https://app.example.com')
        self.assertEqual(create.data.get('source'), 'manual')
        listing = self.client.get(f'/api/v1/oauth-redirects?company_id={self.company.id}')
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(len(listing.data), 1)
        pk = listing.data[0]['id']
        deleted = self.client.delete(f'/api/v1/oauth-redirects/{pk}?company_id={self.company.id}')
        self.assertEqual(deleted.status_code, 204)

    def test_create_with_hosting_source(self):
        create = self.client.post(
            f'/api/v1/oauth-redirects?company_id={self.company.id}',
            {
                'base_url': 'https://preview.shellui.app',
                'label': 'From admin',
                'source': 'hosting',
            },
            format='json',
        )
        self.assertEqual(create.status_code, 201, create.data)
        self.assertEqual(create.data['source'], 'hosting')
        self.assertEqual(create.data['base_url'], 'https://preview.shellui.app')


@override_settings(
    ALLOWED_HOSTS=['testserver', 'localhost', '127.0.0.1'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class HostingOAuthRedirectSyncTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='Hosting Sync Co', slug='hosting-sync-co')
        self.member = User.objects.create_user(
            username='member',
            email='member@example.com',
            password='x',
        )
        self.owner = User.objects.create_user(
            username='owner',
            email='owner@example.com',
            password='x',
        )
        self.staff = User.objects.create_user(
            username='staff',
            email='staff@example.com',
            password='x',
            is_staff=True,
        )
        set_company_access(self.company, self.member, enabled=True)
        set_company_access(self.company, self.owner, enabled=True)
        set_company_access(self.company, self.staff, enabled=True)
        self.company.members.add(self.member, self.owner, self.staff)
        self.company.owners.add(self.owner)

    def _auth_user(self, user):
        self.client.force_authenticate(
            user=user,
            token={'company_id': self.company.id},
        )

    def test_upsert_and_delete_hosting_redirect(self):
        self._auth_user(self.owner)
        created = self.client.put(
            '/api/v1/hosting-oauth-redirects',
            {
                'base_url': 'https://abc123.shellui.app/',
                'label': 'Preview site',
            },
            format='json',
        )
        self.assertEqual(created.status_code, 201, created.data)
        self.assertEqual(created.data['base_url'], 'https://abc123.shellui.app')
        self.assertEqual(created.data['source'], 'hosting')
        self.assertEqual(created.data['label'], 'Preview site')

        again = self.client.put(
            '/api/v1/hosting-oauth-redirects',
            {
                'base_url': 'https://abc123.shellui.app',
                'label': 'Renamed',
            },
            format='json',
        )
        self.assertEqual(again.status_code, 200, again.data)
        self.assertEqual(again.data['label'], 'Renamed')
        self.assertEqual(
            CompanyOAuthRedirect.objects.filter(
                company=self.company,
                source=CompanyOAuthRedirect.SOURCE_HOSTING,
            ).count(),
            1,
        )

        deleted = self.client.delete(
            '/api/v1/hosting-oauth-redirects',
            {'base_url': 'https://abc123.shellui.app'},
            format='json',
        )
        self.assertEqual(deleted.status_code, 204)
        self.assertFalse(
            CompanyOAuthRedirect.objects.filter(company=self.company).exists(),
        )

    def test_rejects_unauthenticated(self):
        response = self.client.put(
            '/api/v1/hosting-oauth-redirects',
            {'base_url': 'https://abc123.shellui.app'},
            format='json',
        )
        self.assertIn(response.status_code, (401, 403))

    def test_rejects_regular_member(self):
        self._auth_user(self.member)
        put_response = self.client.put(
            '/api/v1/hosting-oauth-redirects',
            {'base_url': 'https://abc123.shellui.app'},
            format='json',
        )
        self.assertEqual(put_response.status_code, 403)
        delete_response = self.client.delete(
            '/api/v1/hosting-oauth-redirects',
            {'base_url': 'https://abc123.shellui.app'},
            format='json',
        )
        self.assertEqual(delete_response.status_code, 403)
        self.assertFalse(
            CompanyOAuthRedirect.objects.filter(company=self.company).exists(),
        )

    def test_staff_can_sync_hosting_redirect(self):
        self._auth_user(self.staff)
        response = self.client.put(
            '/api/v1/hosting-oauth-redirects',
            {'base_url': 'https://staff-preview.shellui.app'},
            format='json',
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.data['source'], 'hosting')

    def test_rejects_disabled_owner(self):
        set_company_access(self.company, self.owner, enabled=False)
        self._auth_user(self.owner)
        response = self.client.put(
            '/api/v1/hosting-oauth-redirects',
            {'base_url': 'https://abc123.shellui.app'},
            format='json',
        )
        self.assertEqual(response.status_code, 403)

    def test_delete_does_not_remove_manual_rows(self):
        CompanyOAuthRedirect.objects.create(
            company=self.company,
            base_url='https://abc123.shellui.app',
            source=CompanyOAuthRedirect.SOURCE_MANUAL,
        )
        self._auth_user(self.owner)
        deleted = self.client.delete(
            '/api/v1/hosting-oauth-redirects',
            {'base_url': 'https://abc123.shellui.app'},
            format='json',
        )
        self.assertEqual(deleted.status_code, 204)
        self.assertTrue(
            CompanyOAuthRedirect.objects.filter(
                company=self.company,
                source=CompanyOAuthRedirect.SOURCE_MANUAL,
            ).exists(),
        )
