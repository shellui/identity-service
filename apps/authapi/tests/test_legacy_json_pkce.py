"""Leftover JSON login endpoints require S256 PKCE on every redirect (#99)."""

from unittest.mock import patch

from allauth.socialaccount.models import SocialApp
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.authapi.magic_link import create_magic_link_token
from apps.authapi.oauth import OAuthTokenBundle
from apps.authapi.tests.pkce_constants import CHALLENGE, PKCE_JSON, VERIFIER
from apps.companies.access import set_company_access
from apps.companies.models import Company, CompanyOAuthClient, CompanyOAuthRedirect

User = get_user_model()

WEB = 'https://shell.example.com/login/callback'


@override_settings(
    ALLOWED_HOSTS=['testserver', 'localhost', '127.0.0.1'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class LegacyJsonPkceTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = APIClient()
        self.company = Company.objects.create(name='JSON PKCE Co', slug='json-pkce-co')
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
        user = User.objects.create_user(username='member', email='member@example.com', password='x')
        set_company_access(self.company, user, enabled=True)

    def test_social_authorize_requires_pkce_for_https(self):
        response = self.client.get(
            '/api/v1/providers/github/authorize/',
            {'company_id': self.company.id, 'redirect_uri': WEB},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data['error_code'], 'pkce_required')

    @patch('apps.authapi.views.exchange_code_for_token')
    def test_social_login_requires_pkce_for_https(self, exchange):
        response = self.client.post(
            f'/api/v1/providers/github/login/?company_id={self.company.id}',
            {'code': 'auth-code', 'redirect_uri': WEB},
            format='json',
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data['error_code'], 'pkce_required')
        self.assertFalse(exchange.called)

    @patch(
        'apps.authapi.oauth_user._fetch_github_verified_primary_email',
        return_value=('member@example.com', True),
    )
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={'id': 1, 'login': 'member', 'email': 'member@example.com', 'name': 'Member'},
    )
    def test_social_login_accepts_https_with_pkce(self, _userinfo, exchange, _gh):
        response = self.client.post(
            f'/api/v1/providers/github/login/?company_id={self.company.id}',
            {'code': 'auth-code', 'redirect_uri': WEB, **PKCE_JSON},
            format='json',
        )
        self.assertEqual(response.status_code, 200, response.data)
        self.assertTrue(exchange.called)

    @patch('apps.authapi.views.exchange_code_for_token')
    def test_oauth_exchange_requires_pkce_for_https(self, exchange):
        response = self.client.post(
            f'/api/v1/oauth/exchange?company_id={self.company.id}',
            {'provider': 'github', 'code': 'auth-code', 'redirect_uri': WEB},
            format='json',
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data['error_code'], 'pkce_required')
        self.assertFalse(exchange.called)

    @patch(
        'apps.authapi.oauth_user._fetch_github_verified_primary_email',
        return_value=('member@example.com', True),
    )
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={'id': 1, 'login': 'member', 'email': 'member@example.com', 'name': 'Member'},
    )
    def test_oauth_exchange_accepts_https_with_pkce(self, _userinfo, exchange, _gh):
        response = self.client.post(
            f'/api/v1/oauth/exchange?company_id={self.company.id}',
            {'provider': 'github', 'code': 'auth-code', 'redirect_uri': WEB, **PKCE_JSON},
            format='json',
        )
        self.assertEqual(response.status_code, 200, response.data)
        self.assertTrue(exchange.called)

    def test_magic_link_json_requires_verifier_for_https(self):
        _row, raw = create_magic_link_token(
            company=self.company,
            email='member@example.com',
            redirect_to=WEB,
            code_challenge=CHALLENGE,
        )
        missing = self.client.post(
            '/api/v1/magic-link/verify',
            {'token': raw, 'company_id': self.company.id},
            format='json',
        )
        self.assertEqual(missing.status_code, 400)
        self.assertEqual(missing.data['error_code'], 'pkce_required')
        ok = self.client.post(
            '/api/v1/magic-link/verify',
            {'token': raw, 'company_id': self.company.id, 'code_verifier': VERIFIER},
            format='json',
        )
        self.assertEqual(ok.status_code, 200, ok.data)
        self.assertIn('access_token', ok.data)
