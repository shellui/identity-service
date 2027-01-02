"""JWT authenticate tags the current OpenTelemetry span."""

from __future__ import annotations

from unittest import mock

from django.contrib.auth import get_user_model
from django.test import RequestFactory, TestCase, override_settings

from apps.agents.models import Agent
from apps.agents.tokens import encode_access_token
from apps.authapi.authentication import ShellUIJWTAuthentication
from apps.authapi.views import _issue_shellui_tokens
from apps.companies.access import set_company_access
from apps.companies.models import Company

User = get_user_model()
RESOURCE = 'https://identity.test/mcp'


@override_settings(
    ALLOWED_HOSTS=['testserver'],
    AUTH_RATE_LIMIT_ENABLED=False,
)
class JwtAuthenticateSpanTagTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.company = Company.objects.create(name='Span Co', slug='span-co')
        self.user = User.objects.create_user(
            username='span-user',
            email='span@example.com',
            password='x',
        )
        set_company_access(self.company, self.user, enabled=True)
        self.company.owners.add(self.user)

    def test_user_access_token_tags_company_and_user(self):
        token = _issue_shellui_tokens(self.user, company=self.company)['access_token']
        request = self.factory.get('/api/v1/user', HTTP_AUTHORIZATION=f'Bearer {token}')
        with mock.patch('config.telemetry.tag_span') as tag_span:
            result = ShellUIJWTAuthentication().authenticate(request)
        self.assertIsNotNone(result)
        user, validated = result
        self.assertEqual(user.pk, self.user.pk)
        tag_span.assert_called_once_with(
            company_id=validated.get('company_id'),
            user_id=self.user.pk,
            agent_id=None,
        )
        self.assertEqual(int(validated.get('company_id')), self.company.pk)

    def test_agent_access_token_tags_company_user_and_agent(self):
        agent = Agent.objects.create(
            company=self.company,
            name='Span agent',
            created_by=self.user,
            services_allowed=['identity'],
        )
        token = encode_access_token(agent, resource=RESOURCE)
        request = self.factory.get('/mcp', HTTP_AUTHORIZATION=f'Bearer {token}')
        with mock.patch('config.telemetry.tag_span') as tag_span:
            result = ShellUIJWTAuthentication().authenticate(request)
        self.assertIsNotNone(result)
        user, validated = result
        self.assertEqual(user.pk, self.user.pk)
        tag_span.assert_called_once_with(
            company_id=validated.get('company_id'),
            user_id=self.user.pk,
            agent_id=validated.get('agent_id'),
        )
        self.assertEqual(str(validated.get('agent_id')), str(agent.pk))
        self.assertEqual(int(validated.get('company_id')), self.company.pk)

    def test_missing_authorization_header_does_not_tag(self):
        request = self.factory.get('/api/v1/user')
        with mock.patch('config.telemetry.tag_span') as tag_span:
            result = ShellUIJWTAuthentication().authenticate(request)
        self.assertIsNone(result)
        tag_span.assert_not_called()
