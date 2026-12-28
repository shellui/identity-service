"""Browser OAuth failures render the unbranded HTML sign-in error page."""

from __future__ import annotations

import html
import json
import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from allauth.socialaccount.models import SocialApp
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, RequestFactory, TestCase, override_settings

from apps.authapi.oauth_confirm import build_oauth_confirm_token
from apps.authapi.signin_error import (
    safe_back_to_app_url,
    safe_web_error_url,
    signin_error_response,
)
from apps.authapi.tests.pkce_constants import CHALLENGE, PKCE_BODY
from apps.companies.models import Company, CompanyOAuthClient, CompanyOAuthRedirect

User = get_user_model()

BROWSER_ACCEPT = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
WEB = 'https://app.example.com/login/callback'


def _href_by_id(page: str, element_id: str) -> str:
    import re

    match = re.search(rf'id="{element_id}"[^>]*href="([^"]+)"', page)
    assert match, page
    return html.unescape(match.group(1))


@override_settings(
    ALLOWED_HOSTS=['testserver', 'localhost', '127.0.0.1'],
    AUTH_RATE_LIMIT_ENABLED=False,
    OAUTH_ALLOW_LOOPBACK_REDIRECTS=True,
    OAUTH_TOKEN_DELIVERY='code',
)
class BrowserOAuthErrorPageTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = Client()
        self.factory = RequestFactory()
        self.company = Company.objects.create(
            name='Browser Errors',
            slug='browser-errors',
            desktop_redirect_schemes=['shellui-playground'],
        )
        CompanyOAuthRedirect.objects.create(
            company=self.company,
            base_url='https://app.example.com',
            is_active=True,
        )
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
        self.user = User.objects.create_user(
            username='browser-user',
            email='browser@example.com',
            password='x',
        )

    def _authorize(self, **params):
        query = {
            'provider': 'github',
            'company_id': self.company.id,
            'redirect_to': WEB,
            **PKCE_BODY,
        }
        query.update(params)
        return query

    def test_mapped_identity_and_authorize_codes_have_page_copy(self):
        request = self.factory.get('/api/v1/authorize', HTTP_ACCEPT='text/html')
        identity = signin_error_response(
            request,
            message='Invalid provider profile.',
            error_code='oauth_identity_failed',
        )
        identity_body = html.unescape(identity.content.decode())
        self.assertIn('data-error-code="oauth_identity_failed"', identity_body)
        self.assertIn('did not return a usable account', identity_body)
        self.assertNotIn('Sign-in did not finish. Go back and start again.', identity_body)

        disabled = self.client.get(
            '/api/v1/authorize',
            self._authorize(provider='google'),
            HTTP_ACCEPT=BROWSER_ACCEPT,
        )
        self.assertEqual(disabled.status_code, 400)
        disabled_body = html.unescape(disabled.content.decode())
        self.assertIn('data-error-code="provider_disabled"', disabled_body)
        self.assertIn('This sign-in method is not available', disabled_body)

        missing_company = self.client.get(
            '/api/v1/authorize',
            {'provider': 'github', 'redirect_to': WEB, **PKCE_BODY},
            HTTP_ACCEPT=BROWSER_ACCEPT,
        )
        self.assertEqual(missing_company.status_code, 400)
        self.assertIn(
            'data-error-code="authorize_company"',
            missing_company.content.decode(),
        )

    def test_web_pkce_error_links_back_to_the_allowlisted_app(self):
        response = self.client.get(
            '/api/v1/authorize',
            {
                'provider': 'github',
                'company_id': self.company.id,
                'redirect_to': WEB,
            },
            HTTP_ACCEPT=BROWSER_ACCEPT,
        )
        self.assertEqual(response.status_code, 400)
        body = response.content.decode()
        self.assertIn('data-error-code="pkce_required"', body)
        self.assertIn('Back to the app', body)
        href = _href_by_id(body, 'back-to-app')
        parsed = urlsplit(href)
        self.assertEqual(f'{parsed.scheme}://{parsed.netloc}{parsed.path}', WEB)
        query = parse_qs(parsed.query)
        self.assertEqual(query['shellui_oauth_error_code'], ['pkce_required'])
        self.assertNotIn('shellui_auth_code', href)
        self.assertNotIn('token', href)
        self.assertNotIn(CHALLENGE, body)

    def test_open_redirects_never_become_the_back_link(self):
        request = self.factory.get('/api/v1/authorize', HTTP_ACCEPT='text/html')
        rejected = (
            'https://evil.example/phish',
            'http://evil.example/phish',
            '//evil.example/phish',
            'javascript:alert(1)',
            'data:text/html,hi',
            'https://user:pass@app.example.com/login/callback',
            'https://app.example.com.evil.example/login/callback',
            '/\\evil.example',
        )
        for target in rejected:
            self.assertIsNone(
                safe_web_error_url(request, self.company, target, 'pkce_required'),
                target,
            )
            self.assertIsNone(
                safe_back_to_app_url(request, self.company, target, 'pkce_required'),
                target,
            )

        page = self.client.get(
            '/api/v1/authorize',
            self._authorize(redirect_to='https://evil.example/phish'),
            HTTP_ACCEPT=BROWSER_ACCEPT,
        )
        self.assertEqual(page.status_code, 400)
        body = page.content.decode()
        self.assertIn('data-error-code="redirect_not_allowed"', body)
        self.assertNotIn('id="back-to-app"', body)
        self.assertNotIn('https://evil.example', body)

        inactive = Company.objects.create(name='Other', slug='other-browser-errors')
        CompanyOAuthRedirect.objects.create(
            company=inactive,
            base_url='https://other.example.com',
            is_active=False,
        )
        other = self.client.get(
            '/api/v1/authorize',
            {
                'provider': 'github',
                'company_id': inactive.id,
                'redirect_to': 'https://other.example.com/login/callback',
                **PKCE_BODY,
            },
            HTTP_ACCEPT=BROWSER_ACCEPT,
        )
        self.assertNotIn('id="back-to-app"', other.content.decode())
        self.assertNotIn('https://other.example.com', other.content.decode())

    def test_bare_confirm_get_is_html_for_browsers_and_json_for_api_clients(self):
        browser = self.client.get('/api/v1/oauth/confirm', HTTP_ACCEPT=BROWSER_ACCEPT)
        self.assertEqual(browser.status_code, 400)
        self.assertIn('text/html', browser['Content-Type'])
        body = browser.content.decode()
        self.assertIn('data-error-code="oauth_confirm_missing"', body)
        self.assertIn('This confirmation is incomplete', html.unescape(body))
        self.assertNotIn('<html', self.client.get('/api/v1/oauth/confirm').content.decode())
        api = self.client.get('/api/v1/oauth/confirm', HTTP_ACCEPT='application/json')
        self.assertEqual(api.status_code, 400)
        self.assertEqual(api.json(), {'error': 'Invalid action.'})

    def test_invalid_and_expired_confirm_tokens_are_html_for_browsers(self):
        invalid = self.client.post(
            '/api/v1/oauth/confirm',
            {'confirm_token': 'not-a-token'},
            HTTP_ACCEPT=BROWSER_ACCEPT,
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertIn('data-error-code="oauth_confirm_invalid"', invalid.content.decode())
        api = self.client.post(
            '/api/v1/oauth/confirm',
            {'confirm_token': 'not-a-token'},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(api.json()['error'], 'Invalid confirmation token.')

        token = build_oauth_confirm_token(
            user_id=self.user.id,
            company_id=self.company.id,
            provider='github',
            redirect_to=WEB,
            company_oauth_client_id=self.oauth_client.id,
        )
        with patch('django.core.signing.time.time', return_value=time.time() + 3600):
            expired = self.client.post(
                '/api/v1/oauth/confirm',
                {'confirm_token': token},
                HTTP_ACCEPT=BROWSER_ACCEPT,
            )
        self.assertEqual(expired.status_code, 400)
        expired_body = html.unescape(expired.content.decode())
        self.assertIn('data-error-code="oauth_confirm_expired"', expired_body)
        self.assertIn('This confirmation has expired', expired_body)
        self.assertNotIn(token, expired_body)

    def test_csrf_failure_on_confirm_is_html_for_browsers(self):
        csrf_client = Client(enforce_csrf_checks=True)
        browser = csrf_client.post(
            '/api/v1/oauth/confirm',
            {'confirm_token': 'x'},
            HTTP_ACCEPT=BROWSER_ACCEPT,
        )
        self.assertEqual(browser.status_code, 403)
        self.assertIn('text/html', browser['Content-Type'])
        body = html.unescape(browser.content.decode())
        self.assertIn('data-error-code="csrf_failed"', body)
        self.assertIn('This form has expired', body)
        self.assertNotIn('CSRF verification failed', body)

        api = csrf_client.post(
            '/api/v1/oauth/confirm',
            {'confirm_token': 'x'},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(api.status_code, 403)
        self.assertEqual(api.json()['error_code'], 'csrf_failed')
        self.assertNotIn(b'<html', api.content.lower())

    def test_csrf_on_a_json_api_path_stays_json(self):
        from config import errors

        request = RequestFactory().post('/api/v1/token', HTTP_ACCEPT=BROWSER_ACCEPT)
        response = errors.csrf_failure(request, reason='CSRF cookie not set.')
        self.assertEqual(response.status_code, 403)
        self.assertTrue(response['Content-Type'].startswith('application/json'))
        self.assertEqual(json.loads(response.content)['error_code'], 'csrf_failed')


@override_settings(
    ALLOWED_HOSTS=['testserver', 'localhost', '127.0.0.1'],
    AUTH_RATE_LIMIT_ENABLED=True,
    AUTH_RATE_LIMITS={'oauth': {'limit': 1, 'window': 60}},
    OAUTH_ALLOW_LOOPBACK_REDIRECTS=True,
)
class BrowserOAuthRateLimitTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = Client()
        self.company = Company.objects.create(name='Rate Co', slug='rate-browser')
        CompanyOAuthRedirect.objects.create(
            company=self.company,
            base_url='https://app.example.com',
            is_active=True,
        )
        app = SocialApp.objects.create(
            provider='github',
            name='GitHub Rate',
            client_id='cid',
            secret='csecret',
        )
        CompanyOAuthClient.objects.create(company=self.company, social_app=app, is_active=True)

    def test_browser_oauth_429_is_html_and_api_clients_stay_json(self):
        params = {
            'provider': 'github',
            'company_id': self.company.id,
            'redirect_to': WEB,
            **PKCE_BODY,
        }
        first = self.client.get('/api/v1/authorize', params, HTTP_ACCEPT=BROWSER_ACCEPT)
        self.assertNotEqual(first.status_code, 429)
        limited = self.client.get('/api/v1/authorize', params, HTTP_ACCEPT=BROWSER_ACCEPT)
        self.assertEqual(limited.status_code, 429)
        self.assertIn('text/html', limited['Content-Type'])
        body = html.unescape(limited.content.decode())
        self.assertIn('data-error-code="rate_limited"', body)
        self.assertIn('Too many sign-in attempts', body)
        self.assertTrue(limited.get('Retry-After'))
        href = _href_by_id(limited.content.decode(), 'back-to-app')
        self.assertTrue(href.startswith(WEB))

        cache.clear()
        self.client.get('/api/v1/authorize', params, HTTP_ACCEPT='application/json')
        api = self.client.get('/api/v1/authorize', params, HTTP_ACCEPT='application/json')
        self.assertEqual(api.status_code, 429)
        self.assertEqual(api.json()['error_code'], 'rate_limited')
        self.assertNotIn('<html', api.content.decode())
