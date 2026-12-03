"""Per-company MCP policy: default on, owner toggle, and connection refusal."""

from __future__ import annotations

import json
from datetime import timedelta
from urllib.parse import urlencode

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient
from shellui_django.mcp.internal import build_mcp_revocation_assertion

from apps.actions.models import EventLog
from apps.agents.mcp_resources import company_allows_mcp, mcp_enabled_for_company
from apps.agents.models import Agent, McpApprovalRequest, McpOAuthClient
from apps.agents.tokens import encode_access_token
from apps.agents.tests.mcp_test_settings import TEST_CALLER_SIGNING, TRUSTED_TEST_CALLER_SETTINGS, rs256_identity_settings
from apps.authapi.client_pkce import s256_challenge
from apps.authapi.views import _issue_shellui_tokens
from apps.companies.access import set_company_access
from apps.companies.models import Company

User = get_user_model()

SETTINGS = dict(
    JWT_ISSUER='https://identity.test',
    JWT_AUDIENCE='shellui-test',
    AI_SERVICE_URL='https://ai.test',
    AUTH_RATE_LIMIT_ENABLED=False,
    MCP_DYNAMIC_CLIENT_REGISTRATION=True,
)

REDIRECT = 'https://chatgpt.com/connector_platform_oauth_redirect'


@override_settings(**SETTINGS)
class CompanyMcpEnabledApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.company = Company.objects.create(name='Policy Co', slug='policy-co')
        self.owner = User.objects.create_user(
            username='owner',
            email='owner@policy-co.example',
            password='unused',
        )
        self.member = User.objects.create_user(
            username='member',
            email='member@policy-co.example',
            password='unused',
        )
        set_company_access(self.company, self.owner, enabled=True)
        set_company_access(self.company, self.member, enabled=True)
        self.company.owners.add(self.owner)
        self.owner_auth = f'Bearer {_issue_shellui_tokens(self.owner, company=self.company)["access_token"]}'
        self.member_auth = f'Bearer {_issue_shellui_tokens(self.member, company=self.company)["access_token"]}'
        self.url = f'/api/v1/companies/{self.company.pk}/'

    def test_new_company_allows_mcp_by_default(self):
        self.assertTrue(self.company.mcp_enabled)
        self.assertTrue(company_allows_mcp(self.company.id))
        self.assertTrue(mcp_enabled_for_company(self.company.id))
        response = self.client.get(self.url, HTTP_AUTHORIZATION=self.owner_auth)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertTrue(response.json()['mcp_enabled'])

    def test_owner_can_disable_and_reenable_mcp(self):
        disabled = self.client.patch(
            self.url,
            data={'mcp_enabled': False},
            format='json',
            HTTP_AUTHORIZATION=self.owner_auth,
        )
        self.assertEqual(disabled.status_code, status.HTTP_200_OK)
        self.assertFalse(disabled.json()['mcp_enabled'])
        self.company.refresh_from_db()
        self.assertFalse(self.company.mcp_enabled)
        self.assertFalse(company_allows_mcp(self.company.id))
        self.assertFalse(mcp_enabled_for_company(self.company.id))
        log = EventLog.objects.get(event_type='identity.company.mcp_enabled.changed')
        self.assertEqual(log.company_id, self.company.id)
        self.assertEqual(log.user_id, self.owner.pk)
        self.assertEqual(log.data.get('state'), 'off')
        self.assertEqual(log.data.get('previous_state'), 'on')

        enabled = self.client.patch(
            self.url,
            data={'mcp_enabled': True},
            format='json',
            HTTP_AUTHORIZATION=self.owner_auth,
        )
        self.assertEqual(enabled.status_code, status.HTTP_200_OK)
        self.assertTrue(enabled.json()['mcp_enabled'])

    def test_member_cannot_change_mcp_enabled(self):
        response = self.client.patch(
            self.url,
            data={'mcp_enabled': False},
            format='json',
            HTTP_AUTHORIZATION=self.member_auth,
        )
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.company.refresh_from_db()
        self.assertTrue(self.company.mcp_enabled)

    def test_staff_member_can_toggle_mcp_but_not_rename(self):
        staff = User.objects.create_user(
            username='staff',
            email='staff@policy-co.example',
            password='unused',
            is_staff=True,
        )
        set_company_access(self.company, staff, enabled=True)
        auth = f'Bearer {_issue_shellui_tokens(staff, company=self.company)["access_token"]}'
        renamed = self.client.patch(
            self.url,
            data={'name': 'Renamed Co'},
            format='json',
            HTTP_AUTHORIZATION=auth,
        )
        self.assertEqual(renamed.status_code, status.HTTP_403_FORBIDDEN)
        self.company.refresh_from_db()
        self.assertEqual(self.company.name, 'Policy Co')
        disabled = self.client.patch(
            self.url,
            data={'mcp_enabled': False},
            format='json',
            HTTP_AUTHORIZATION=auth,
        )
        self.assertEqual(disabled.status_code, status.HTTP_200_OK)
        self.assertFalse(disabled.json()['mcp_enabled'])


@override_settings(**SETTINGS)
class CompanyMcpEnabledAgentTests(TestCase):
    def setUp(self):
        self.company = Company.objects.create(name='Agent Policy Co', slug='agent-policy-co')
        self.owner = User.objects.create_user(
            username='agent-owner',
            email='owner@agent-policy.example',
            password='unused',
        )
        set_company_access(self.company, self.owner, enabled=True)
        self.company.owners.add(self.owner)

    def _agent_token(self):
        agent = Agent.objects.create(
            company=self.company,
            name='Caller',
            created_by=self.owner,
            access_mode=Agent.ACCESS_FULL,
            read_level=Agent.READ_SENSITIVE,
            services_allowed=['identity'],
        )
        token = encode_access_token(agent, resource='https://identity.test/mcp')
        return agent, token

    def _mcp(self, token, arguments):
        response = self.client.post(
            '/mcp',
            data=json.dumps(
                {
                    'jsonrpc': '2.0',
                    'id': 1,
                    'method': 'tools/call',
                    'params': {'name': 'identity_update_companies', 'arguments': arguments},
                }
            ),
            content_type='application/json',
            HTTP_AUTHORIZATION=f'Bearer {token}',
        )
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()['result']

    def test_agent_cannot_turn_mcp_off(self):
        agent, token = self._agent_token()
        first = self._mcp(token, {'id': self.company.pk, 'mcp_enabled': False})
        self.assertEqual((first.get('meta') or {}).get('status'), 'pending', json.dumps(first))
        McpApprovalRequest.objects.filter(agent=agent).update(status=McpApprovalRequest.STATUS_APPROVED)
        result = self._mcp(token, {'id': self.company.pk, 'mcp_enabled': False})
        text = json.dumps(result)
        self.assertTrue(result.get('isError'), text)
        self.assertIn('agent_cannot_change_mcp_enabled', text)
        self.company.refresh_from_db()
        self.assertTrue(self.company.mcp_enabled)

    def test_agent_noop_mcp_enabled_is_allowed(self):
        agent, token = self._agent_token()
        first = self._mcp(token, {'id': self.company.pk, 'mcp_enabled': True})
        self.assertEqual((first.get('meta') or {}).get('status'), 'pending', json.dumps(first))
        McpApprovalRequest.objects.filter(agent=agent).update(status=McpApprovalRequest.STATUS_APPROVED)
        result = self._mcp(token, {'id': self.company.pk, 'mcp_enabled': True})
        self.assertFalse(result.get('isError'), json.dumps(result))
        self.company.refresh_from_db()
        self.assertTrue(self.company.mcp_enabled)


@override_settings(**SETTINGS)
class CompanyMcpEnabledPersonalStatusTests(TestCase):
    def setUp(self):
        self.company = Company.objects.create(name='Status Co', slug='status-co')
        self.user = User.objects.create_user(username='mem', email='mem@status-co.example', password='unused')
        set_company_access(self.company, self.user, enabled=True)
        self.token = _issue_shellui_tokens(self.user, company=self.company)['access_token']
        self.resource = f'https://ai.test/c/{self.company.id}/mcp'

    def _status(self):
        return self.client.get(
            '/api/v1/mcp/personal/status',
            HTTP_AUTHORIZATION=f'Bearer {self.token}',
            HTTP_X_SHELLUI_COMPANY_ID=str(self.company.id),
        )

    def test_status_reports_company_policy(self):
        response = self._status()
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body['mcp_enabled'])
        self.assertTrue(body['company_mcp_enabled'])
        self.assertEqual(body['mcp_url'], self.resource)

        self.company.mcp_enabled = False
        self.company.save(update_fields=['mcp_enabled'])
        body = self._status().json()
        self.assertFalse(body['mcp_enabled'])
        self.assertFalse(body['company_mcp_enabled'])
        self.assertIsNone(body['mcp_url'])

    def test_create_personal_agent_refuses_when_disabled(self):
        self.company.mcp_enabled = False
        self.company.save(update_fields=['mcp_enabled'])
        expires = (timezone.now() + timedelta(days=7)).isoformat()
        created = self.client.post(
            '/api/v1/mcp/personal/agents/create',
            data=json.dumps(
                {
                    'name': 'CLI',
                    'services': ['identity'],
                    'access_mode': 'read_only',
                    'read_level': 'safe',
                    'allow_destructive': False,
                    'expires_at': expires,
                }
            ),
            content_type='application/json',
            HTTP_AUTHORIZATION=f'Bearer {self.token}',
            HTTP_X_SHELLUI_COMPANY_ID=str(self.company.id),
        )
        self.assertEqual(created.status_code, 403)
        self.assertEqual(created.json(), {'error': 'mcp_disabled'})


@override_settings(**SETTINGS)
class CompanyMcpEnabledAuthorizeTests(TestCase):
    def setUp(self):
        self.company = Company.objects.create(name='Authz Co', slug='authz-co')
        self.user = User.objects.create_user(username='ella', email='ella@authz-co.example', password='unused')
        set_company_access(self.company, self.user, enabled=True)
        self.client_row = McpOAuthClient.objects.create(
            client_id='client-policy',
            client_name='Policy Client',
            redirect_uris=[REDIRECT],
        )
        self.resource = f'https://ai.test/c/{self.company.id}/mcp'
        self.verifier = 'v' * 43

    def _query(self):
        return '/oauth/mcp/authorize?' + urlencode(
            {
                'response_type': 'code',
                'client_id': self.client_row.client_id,
                'redirect_uri': REDIRECT,
                'code_challenge': s256_challenge(self.verifier),
                'code_challenge_method': 'S256',
                'resource': self.resource,
                'state': 'st4te',
            }
        )

    def test_authorize_refuses_when_mcp_is_disabled(self):
        self.company.mcp_enabled = False
        self.company.save(update_fields=['mcp_enabled'])
        self.client.force_login(self.user)
        response = self.client.get(self._query())
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'data-error-code="mcp_disabled"', status_code=403)
        self.assertContains(response, 'MCP is disabled for this company.', status_code=403)


@override_settings(**SETTINGS)
class CompanyMcpEnabledDeviceTests(TestCase):
    def setUp(self):
        self.company = Company.objects.create(name='Device Co', slug='device-co')
        self.client_row = McpOAuthClient.objects.create(
            client_id='device-client',
            client_name='Device Client',
            redirect_uris=[REDIRECT],
        )
        self.resource = f'https://ai.test/c/{self.company.id}/mcp'

    def test_device_code_refuses_when_mcp_is_disabled(self):
        self.company.mcp_enabled = False
        self.company.save(update_fields=['mcp_enabled'])
        response = self.client.post(
            '/oauth/mcp/device/code',
            data={
                'client_id': self.client_row.client_id,
                'resource': self.resource,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {'error': 'mcp_disabled'})


@override_settings(**{**TRUSTED_TEST_CALLER_SETTINGS, **SETTINGS})
class CompanyMcpEnabledInternalStatusTests(TestCase):
    def setUp(self):
        self.company = Company.objects.create(name='Internal Co', slug='internal-co')

    def _get(self, company_id):
        assertion = build_mcp_revocation_assertion(
            audience_url='https://identity.test',
            **TEST_CALLER_SIGNING,
        )
        return self.client.get(
            '/api/v1/mcp/internal/company-mcp-status',
            {'company_id': company_id},
            HTTP_AUTHORIZATION=f'Bearer {assertion}',
        )

    def test_internal_status_returns_policy(self):
        with rs256_identity_settings():
            response = self._get(self.company.id)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {'company_id': self.company.id, 'mcp_enabled': True})

            self.company.mcp_enabled = False
            self.company.save(update_fields=['mcp_enabled'])
            assertion = build_mcp_revocation_assertion(
                audience_url='https://identity.test',
                **TEST_CALLER_SIGNING,
            )
            response = self.client.get(
                '/api/v1/mcp/internal/company-mcp-status',
                {'company_id': self.company.id},
                HTTP_AUTHORIZATION=f'Bearer {assertion}',
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {'company_id': self.company.id, 'mcp_enabled': False})

    def test_internal_status_unknown_company_is_not_found(self):
        with rs256_identity_settings():
            response = self._get(999999)
            self.assertEqual(response.status_code, 404)
            self.assertEqual(response.json(), {'error': 'not_found'})

    def test_internal_status_requires_assertion(self):
        response = self.client.get(
            '/api/v1/mcp/internal/company-mcp-status',
            {'company_id': self.company.id},
        )
        self.assertEqual(response.status_code, 401)


@override_settings(**SETTINGS)
class CompanyMcpEnabledTokenGrantTests(TestCase):
    def setUp(self):
        self.company = Company.objects.create(name='Grant Co', slug='grant-co')
        self.user = User.objects.create_user(username='grant', email='grant@grant-co.example', password='unused')
        set_company_access(self.company, self.user, enabled=True)
        self.client_row = McpOAuthClient.objects.create(
            client_id='grant-client',
            client_name='Grant Client',
            redirect_uris=[REDIRECT],
        )
        self.resource = f'https://ai.test/c/{self.company.id}/mcp'
        self.verifier = 'v' * 43

    def _issue_code(self) -> str:
        from urllib.parse import parse_qs, urlsplit

        from django.test import Client

        browser = Client()
        browser.force_login(self.user)
        query = urlencode(
            {
                'response_type': 'code',
                'client_id': self.client_row.client_id,
                'redirect_uri': REDIRECT,
                'code_challenge': s256_challenge(self.verifier),
                'code_challenge_method': 'S256',
                'resource': self.resource,
                'state': 'st',
            }
        )
        approved = browser.post(
            '/oauth/mcp/authorize?' + query,
            {
                'response_type': 'code',
                'client_id': self.client_row.client_id,
                'redirect_uri': REDIRECT,
                'code_challenge': s256_challenge(self.verifier),
                'code_challenge_method': 'S256',
                'resource': self.resource,
                'state': 'st',
                'decision': 'approve',
                'services': ['identity', 'ai'],
                'access_mode': 'ask',
                'read_level': 'safe',
            },
        )
        self.assertEqual(approved.status_code, 302, approved.content)
        return parse_qs(urlsplit(approved['Location']).query)['code'][0]

    def _redeem(self, code):
        return self.client.post(
            '/oauth/mcp/token',
            data={
                'grant_type': 'authorization_code',
                'code': code,
                'redirect_uri': REDIRECT,
                'client_id': self.client_row.client_id,
                'code_verifier': self.verifier,
                'resource': self.resource,
            },
        )

    def test_authorization_code_redemption_refuses_after_mcp_is_turned_off(self):
        code = self._issue_code()
        self.company.mcp_enabled = False
        self.company.save(update_fields=['mcp_enabled'])
        response = self._redeem(code)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {'error': 'mcp_disabled'})

    def test_refresh_token_grant_refuses_after_mcp_is_turned_off(self):
        issued = self._redeem(self._issue_code())
        self.assertEqual(issued.status_code, 200, issued.content)
        refresh = issued.json()['refresh_token']
        self.company.mcp_enabled = False
        self.company.save(update_fields=['mcp_enabled'])
        response = self.client.post(
            '/oauth/mcp/token',
            data={
                'grant_type': 'refresh_token',
                'refresh_token': refresh,
                'resource': self.resource,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {'error': 'mcp_disabled'})

