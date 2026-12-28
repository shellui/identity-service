"""OAuth login UX: skip the method picker, skip GitHub confirm, and page language."""

from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from allauth.socialaccount.models import SocialApp
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.authapi.oauth import OAuthTokenBundle
from apps.authapi.oauth_state import OAUTH_STATE_NONCE_COOKIE, build_oauth_state, parse_oauth_state
from apps.authapi.tests.pkce_constants import CHALLENGE, PKCE_BODY
from apps.companies.models import Company, CompanyOAuthClient, CompanyOAuthRedirect


@override_settings(
    ALLOWED_HOSTS=['testserver', 'localhost', '127.0.0.1'],
    OAUTH_ALLOW_LOOPBACK_REDIRECTS=True,
    AUTH_RATE_LIMIT_ENABLED=False,
    OAUTH_TOKEN_DELIVERY='code',
)
class OAuthLoginUxTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='UX Co', slug='ux-co')
        self.github_app = SocialApp.objects.create(
            provider='github',
            name='GitHub Test',
            client_id='cid',
            secret='csecret',
        )
        self.github_client = CompanyOAuthClient.objects.create(
            company=self.company,
            social_app=self.github_app,
            is_active=True,
        )
        CompanyOAuthRedirect.objects.create(
            company=self.company,
            base_url='https://shell.example.com',
            is_active=True,
        )
        self.redirect_to = 'https://shell.example.com/login/callback'

    def _enable_google(self):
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

    def _authorize(self, **extra):
        params = {
            'company_id': self.company.id,
            'redirect_to': self.redirect_to,
            **PKCE_BODY,
            **extra,
        }
        return self.client.get('/api/v1/authorize', params)

    def test_single_provider_without_provider_redirects_with_pkce_and_state(self):
        response = self._authorize()
        self.assertEqual(response.status_code, 302)
        self.assertIn(OAUTH_STATE_NONCE_COOKIE, response.cookies)
        qs = parse_qs(urlsplit(response['Location']).query)
        payload, err = parse_oauth_state(qs['state'][0])
        self.assertIsNone(err)
        assert payload is not None
        self.assertEqual(payload['provider'], 'github')
        self.assertEqual(payload['redirect_to'], self.redirect_to)
        self.assertEqual(payload['code_challenge'], CHALLENGE)
        self.assertTrue(qs['redirect_uri'][0].endswith('/api/v1/oauth/callback'))

    def test_single_provider_still_requires_pkce(self):
        response = self.client.get(
            '/api/v1/authorize',
            {'company_id': self.company.id, 'redirect_to': self.redirect_to},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['error_code'], 'pkce_required')

    def test_single_provider_still_rejects_unlisted_redirect(self):
        response = self.client.get(
            '/api/v1/authorize',
            {
                'company_id': self.company.id,
                'redirect_to': 'https://evil.example.com/callback',
                **PKCE_BODY,
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_explicit_provider_skips_picker_when_several_methods_exist(self):
        self._enable_google()
        response = self._authorize(provider='github')
        self.assertEqual(response.status_code, 302)
        qs = parse_qs(urlsplit(response['Location']).query)
        payload, err = parse_oauth_state(qs['state'][0])
        self.assertIsNone(err)
        assert payload is not None
        self.assertEqual(payload['provider'], 'github')

    def test_several_providers_without_provider_show_picker(self):
        self._enable_google()
        response = self._authorize()
        self.assertEqual(response.status_code, 200)
        content = response.content.decode('utf-8')
        self.assertIn('Choose a sign-in method', content)
        self.assertIn('Continue with GitHub', content)
        self.assertIn('Continue with Google', content)
        self.assertIn(CHALLENGE, content)

    def test_method_picker_french(self):
        self._enable_google()
        response = self.client.get(
            '/api/v1/authorize',
            {
                'company_id': self.company.id,
                'redirect_to': self.redirect_to,
                **PKCE_BODY,
            },
            HTTP_ACCEPT_LANGUAGE='fr',
        )
        self.assertEqual(response.status_code, 200)
        content = response.content.decode('utf-8')
        self.assertIn('lang="fr"', content)
        self.assertIn('Choisissez une méthode de connexion', content)
        self.assertIn('Continuer avec GitHub', content)
        self.assertIn('Continuer avec Google', content)

    def _github_callback(self):
        state, _nonce = build_oauth_state(
            provider='github',
            redirect_to=self.redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=self.github_client.id,
            code_challenge=CHALLENGE,
        )
        payload, err = parse_oauth_state(state)
        self.assertIsNone(err)
        assert payload is not None
        self.client.cookies[OAUTH_STATE_NONCE_COOKIE] = payload['nonce']
        return self.client.get('/api/v1/oauth/callback', {'code': 'auth-code', 'state': state})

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
    def test_github_callback_skips_confirm_by_default(self, _userinfo, exchange, _gh_email):
        callback = self._github_callback()
        self.assertEqual(callback.status_code, 302)
        location = callback['Location']
        self.assertTrue(location.startswith(self.redirect_to))
        self.assertIn('shellui_auth_code=', location)
        self.assertTrue(exchange.called)

    @override_settings(OAUTH_SKIP_CONFIRM_PROVIDERS=[])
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
    def test_empty_skip_list_github_shows_confirm(self, _userinfo, _exchange, _gh_email):
        callback = self._github_callback()
        self.assertEqual(callback.status_code, 200)
        self.assertIn(b'Confirm your account', callback.content)

    @override_settings(OAUTH_SKIP_CONFIRM_PROVIDERS=[])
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
    def test_oauth_confirm_french(self, _userinfo, _exchange, _gh_email):
        state, _nonce = build_oauth_state(
            provider='github',
            redirect_to=self.redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=self.github_client.id,
            code_challenge=CHALLENGE,
        )
        payload, err = parse_oauth_state(state)
        self.assertIsNone(err)
        assert payload is not None
        self.client.cookies[OAUTH_STATE_NONCE_COOKIE] = payload['nonce']
        callback = self.client.get(
            '/api/v1/oauth/callback',
            {'code': 'auth-code', 'state': state},
            HTTP_ACCEPT_LANGUAGE='fr-FR,fr;q=0.9',
        )
        self.assertEqual(callback.status_code, 200)
        content = callback.content.decode('utf-8')
        self.assertIn('lang="fr"', content)
        self.assertIn('Confirmez votre compte', content)
        self.assertIn('Continuer en tant que Octo Cat', content)
        self.assertIn('Utiliser un autre compte GitHub', content)
