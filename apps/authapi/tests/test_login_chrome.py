"""End-user login cards omit the Shellui header. CLI, MCP, and staff keep it."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from allauth.socialaccount.models import SocialApp
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase, override_settings

from apps.agents.models import McpOAuthClient
from apps.authapi.magic_link import create_magic_link_token
from apps.authapi.oauth import OAuthTokenBundle
from apps.authapi.oauth_state import OAUTH_STATE_NONCE_COOKIE, build_oauth_state, parse_oauth_state
from apps.authapi.tests.pkce_constants import CHALLENGE, PKCE_BODY
from apps.companies.access import set_company_access
from apps.companies.models import Company, CompanyOAuthClient, CompanyOAuthRedirect
from apps.federation.tests.test_federation import _CryptoMixin
from apps.federation.tests.test_oidc_shellui_login import AI_CLIENT, AI_REDIRECT, _pkce
from apps.federation.tests.test_staff_admin_signin import ADMIN_CLIENT, ADMIN_REDIRECT

User = get_user_model()

TEMPLATES = Path(settings.BASE_DIR) / 'templates'
BRAND_MARKERS = (
    '<header',
    '#logo-shellui-mark',
    'aria-label="Shellui Identity"',
    '· Shellui Identity',
)
END_USER_TEMPLATES = (
    'authapi/oauth_confirm.html',
    'authapi/oauth_method_select.html',
    'authapi/magic_link_confirm.html',
    'authapi/signin_error.html',
    'authapi/signed_out.html',
    'authapi/desktop_return.html',
)
BRANDED_TEMPLATES = (
    'authapi/continue_as.html',
    'authapi/cli_device_code.html',
    'authapi/cli_device_consent.html',
    'authapi/cli_device_signin.html',
    'agents/mcp_signin.html',
    'agents/mcp_consent.html',
    'agents/mcp_device_code.html',
    'federation/oidc_login.html',
    'federation/staff_admin_signin.html',
)

SETTINGS = dict(
    ALLOWED_HOSTS=['testserver', 'localhost', '127.0.0.1'],
    AUTH_RATE_LIMIT_ENABLED=False,
    JWT_ISSUER='https://identity.test',
    JWT_AUDIENCE='shellui-test',
    MAGIC_LINK_ENABLED=True,
    OAUTH_ALLOW_LOOPBACK_REDIRECTS=True,
    OAUTH_TOKEN_DELIVERY='code',
    OAUTH_SKIP_CONFIRM_PROVIDERS=[],
    AI_SERVICE_URL='https://ai.test',
    MCP_DYNAMIC_CLIENT_REGISTRATION=True,
)


def _extends(path: str) -> str:
    first = (TEMPLATES / path).read_text(encoding='utf-8').splitlines()[0]
    return first


class LoginChromeTemplateTests(TestCase):
    def test_end_user_templates_extend_the_unbranded_base(self):
        for path in END_USER_TEMPLATES:
            self.assertEqual(_extends(path), '{% extends "authapi/_end_user_base.html" %}', path)

    def test_cli_mcp_and_staff_templates_keep_the_branded_base(self):
        for path in BRANDED_TEMPLATES:
            self.assertEqual(_extends(path), '{% extends "agents/_mcp_base.html" %}', path)

    def test_unbranded_base_omits_the_header_and_keeps_the_centered_card(self):
        source = (TEMPLATES / 'authapi/_end_user_base.html').read_text(encoding='utf-8')
        self.assertNotIn('<header', source)
        self.assertNotIn('logo-shellui-mark', source)
        self.assertIn('flex flex-1 items-center page-x py-12 sm:py-16', source)
        self.assertIn('max-w-[480px]', source)
        self.assertIn('su-flow', source)


@override_settings(**SETTINGS)
class EndUserLoginChromeTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = Client()
        self.company = Company.objects.create(
            name='Seven23',
            slug='seven23-chrome',
            enable_magic_link=True,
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
            username='ella',
            email='ella@seven23.test',
            password='member-secret',
        )
        set_company_access(self.company, self.user, enabled=True)
        self.redirect_to = 'https://app.example.com/login/callback'

    def _assert_unbranded(self, response, *, status=200):
        self.assertEqual(response.status_code, status, response.content)
        body = response.content.decode()
        for marker in BRAND_MARKERS:
            self.assertNotIn(marker, body)
        self.assertIn('su-flow', body)
        self.assertIn('items-center', body)
        self.assertIn('<title>', body)
        self.assertNotIn('Shellui Identity', body.split('<title>', 1)[1].split('</title>', 1)[0])

    def _assert_branded(self, response, *, status=200):
        self.assertEqual(response.status_code, status, response.content)
        body = response.content.decode()
        self.assertIn('<header', body)
        self.assertIn('#logo-shellui-mark', body)
        self.assertIn('aria-label="Shellui Identity"', body)

    def test_method_picker_is_unbranded(self):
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
        response = self.client.get(
            '/api/v1/authorize',
            {
                'company_id': self.company.id,
                'redirect_to': self.redirect_to,
                **PKCE_BODY,
            },
        )
        self._assert_unbranded(response)
        self.assertContains(response, 'Choose a sign-in method')
        self.assertContains(response, '<title>Choose sign-in method</title>', html=False)

    @patch(
        'apps.authapi.oauth_user._fetch_github_verified_primary_email',
        return_value=('ella@seven23.test', True),
    )
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={'id': 1, 'login': 'ella', 'email': 'ella@seven23.test', 'name': 'Ella'},
    )
    def test_oauth_confirm_is_unbranded(self, _userinfo, _exchange, _gh_email):
        state, _nonce = build_oauth_state(
            provider='github',
            redirect_to=self.redirect_to,
            company_id=self.company.id,
            company_oauth_client_id=self.oauth_client.id,
            code_challenge=CHALLENGE,
        )
        payload, err = parse_oauth_state(state)
        self.assertIsNone(err)
        self.client.cookies[OAUTH_STATE_NONCE_COOKIE] = payload['nonce']
        response = self.client.get('/api/v1/oauth/callback', {'code': 'auth-code', 'state': state})
        self._assert_unbranded(response)
        self.assertContains(response, 'Confirm your account')
        self.assertContains(response, '<title>Confirm sign-in</title>', html=False)

    def test_magic_link_confirm_is_unbranded(self):
        _row, raw = create_magic_link_token(
            company=self.company,
            email=self.user.email,
            redirect_to=self.redirect_to,
            user=self.user,
        )
        response = self.client.get(
            '/api/v1/magic-link/verify',
            {'token': raw, 'company_id': self.company.id},
        )
        self._assert_unbranded(response)
        self.assertContains(response, 'Continue sign-in')

    def test_signin_error_is_unbranded(self):
        response = self.client.get(
            '/api/v1/authorize',
            {
                'provider': 'github',
                'company_id': self.company.id,
                'redirect_to': 'javascript:alert(1)',
                **PKCE_BODY,
            },
            HTTP_ACCEPT='text/html',
        )
        self._assert_unbranded(response, status=400)
        self.assertContains(response, 'data-error-code="invalid_redirect"', status_code=400)

    def test_signed_out_is_unbranded(self):
        response = self.client.get('/oauth/logout')
        self._assert_unbranded(response)
        self.assertContains(response, 'You are signed out')

    @patch(
        'apps.authapi.oauth_user._fetch_github_verified_primary_email',
        return_value=('ella@seven23.test', True),
    )
    @patch(
        'apps.authapi.views.exchange_code_for_token',
        return_value=OAuthTokenBundle(access_token='provider-access'),
    )
    @patch(
        'apps.authapi.views.fetch_provider_userinfo',
        return_value={'id': 1, 'login': 'ella', 'email': 'ella@seven23.test', 'name': 'Ella'},
    )
    def test_desktop_return_is_unbranded(self, _userinfo, _exchange, _gh_email):
        desktop = 'shellui-playground://callback'
        state, _nonce = build_oauth_state(
            provider='github',
            redirect_to=desktop,
            company_id=self.company.id,
            company_oauth_client_id=self.oauth_client.id,
            code_challenge=CHALLENGE,
        )
        payload, err = parse_oauth_state(state)
        self.assertIsNone(err)
        self.client.cookies[OAUTH_STATE_NONCE_COOKIE] = payload['nonce']
        callback = self.client.get('/api/v1/oauth/callback', {'code': 'auth-code', 'state': state})
        token = None
        for line in callback.content.decode().splitlines():
            if 'name="confirm_token"' in line:
                start = line.find('value="') + len('value="')
                token = line[start : line.find('"', start)]
                break
        self.assertTrue(token)
        response = self.client.post('/api/v1/oauth/confirm', {'confirm_token': token})
        self._assert_unbranded(response)
        self.assertContains(response, 'data-desktop-return="success"')

    def test_cli_device_screens_keep_the_header(self):
        issued = self.client.post(
            '/oauth/cli/device/code',
            {'client_id': 'shellui-cli', 'company_id': self.company.id},
        )
        self.assertEqual(issued.status_code, 200, issued.content)
        code_page = self.client.get('/oauth/cli/device')
        self._assert_branded(code_page)
        confirmed = self.client.post('/oauth/cli/device', {'user_code': issued.json()['user_code']})
        self.assertEqual(confirmed.status_code, 302)
        signin = self.client.get('/oauth/cli/signin')
        self._assert_branded(signin)
        self.client.force_login(self.user)
        continue_page = self.client.get('/oauth/cli/device')
        self._assert_branded(continue_page)
        self.assertContains(continue_page, 'Continue as ella@seven23.test')
        continued = self.client.post('/oauth/cli/device', {'account_choice': 'continue'})
        self.assertEqual(continued.status_code, 302)
        consent = self.client.get('/oauth/cli/device')
        self._assert_branded(consent)

    def test_mcp_signin_keeps_the_header(self):
        McpOAuthClient.objects.create(
            client_id='chrome-mcp',
            client_name='Chrome MCP',
            redirect_uris=['https://chatgpt.com/connector_platform_oauth_redirect'],
        )
        start = self.client.get(
            '/oauth/mcp/authorize',
            {
                'response_type': 'code',
                'client_id': 'chrome-mcp',
                'redirect_uri': 'https://chatgpt.com/connector_platform_oauth_redirect',
                'state': 'state-mcp',
                'code_challenge': CHALLENGE,
                'code_challenge_method': 'S256',
                'resource': f'https://ai.test/c/{self.company.id}/mcp',
            },
        )
        self.assertEqual(start.status_code, 302, start.content)
        page = self.client.get('/oauth/mcp/signin')
        self._assert_branded(page)

    def test_homepage_keeps_the_header(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'aria-label="Shellui Identity"')
        self.assertContains(response, '#logo-shellui-mark')

    def test_django_admin_login_is_unchanged(self):
        response = self.client.get('/admin/login/')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Log in')


@override_settings(
    AUTH_RATE_LIMIT_ENABLED=False,
    STAFF_ADMIN_LOGIN_HARDENED=True,
)
class StaffAndOidcLoginChromeTests(_CryptoMixin, TestCase):
    role = 'global'

    def setUp(self):
        self.verifier, self.challenge = _pkce()
        self._enable(
            SHELLUI_INSTANCE_ROLE=self.role,
            OIDC_CLIENTS=[
                {
                    'client_id': AI_CLIENT,
                    'client_secret': 'ai-global-secret-value',
                    'redirect_uris': [AI_REDIRECT],
                    'backchannel_logout_uri': '',
                },
                {
                    'client_id': ADMIN_CLIENT,
                    'client_secret': 'saas-admin-secret-value',
                    'redirect_uris': [ADMIN_REDIRECT],
                    'backchannel_logout_uri': '',
                    'shellui_account_required': False,
                    'shellui_staff_admin': True,
                },
            ],
        )
        self.client = Client()

    def _params(self, client_id, redirect_uri, **extra):
        params = {
            'response_type': 'code',
            'client_id': client_id,
            'redirect_uri': redirect_uri,
            'scope': 'openid email',
            'state': 'state-chrome',
            'nonce': 'nonce-chrome',
            'code_challenge': self.challenge,
            'code_challenge_method': 'S256',
        }
        params.update(extra)
        return params

    def test_oidc_shellui_account_login_keeps_the_header(self):
        response = self.client.get('/oauth/authorize', self._params(AI_CLIENT, AI_REDIRECT))
        self.assertEqual(response.status_code, 200, response.content)
        self.assertContains(response, '#logo-shellui-mark')
        self.assertContains(response, 'aria-label="Shellui Identity"')

    def test_staff_admin_signin_keeps_the_header(self):
        response = self.client.get(
            '/oauth/authorize',
            self._params(ADMIN_CLIENT, ADMIN_REDIRECT, prompt='login', scope='openid email profile'),
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertContains(response, '#logo-shellui-mark')
        self.assertContains(response, 'aria-label="Shellui Identity"')
        self.assertContains(response, 'Staff accounts only')
