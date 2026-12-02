"""Strict OAuth adapter tests for supported release providers."""

from __future__ import annotations

import json
from pathlib import Path

from allauth.socialaccount.models import SocialApp
from django.contrib.sites.models import Site
from django.test import RequestFactory, TestCase

from apps.authapi.provider_registry import get_provider_catalog
from apps.authapi.tests.oauth_supported_provider_fixtures import (
    RELEASE_SUPPORTED_OAUTH_SLUGS,
    extra_settings_for_supported,
)
from apps.authapi.oauth import exchange_code_for_token, fetch_provider_userinfo
from apps.authapi.tests.oauth_strict_harness import (
    _assert_adapter_hosts,
    build_strict_spec,
    run_strict_provider_round_trip,
    strict_provider_http,
)
from apps.authapi.tests.oauth_test_utilities import authorize_get_path, prepare_social_app_for_audit
from apps.companies.models import Company, CompanyOAuthClient

E2E_SLUGS_PATH = Path(__file__).resolve().parents[3] / 'tools' / 'data' / 'oauth_e2e_covered_slugs.json'


def _load_e2e_slugs() -> list[str]:
    return json.loads(E2E_SLUGS_PATH.read_text(encoding='utf-8'))


class OAuthStrictProviderTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.company = Company.objects.create(name='Strict Co', slug='strict-co')
        self.site = Site.objects.get_current()

    def test_release_supported_slugs_match_e2e_coverage_file(self):
        self.assertEqual(RELEASE_SUPPORTED_OAUTH_SLUGS, frozenset(_load_e2e_slugs()))

    def test_catalog_supported_matches_release_list(self):
        supported = {e.docs_slug for e in get_provider_catalog().providers if e.supported}
        self.assertEqual(supported, RELEASE_SUPPORTED_OAUTH_SLUGS | {'saml'})

    def test_assert_adapter_hosts_rejects_missing_profile_url(self):
        with self.assertRaises(ValueError) as ctx:
            _assert_adapter_hosts(
                slug='google',
                authorize_url='https://accounts.google.com/o/oauth2/v2/auth',
                access_token_url='https://oauth2.googleapis.com/token',
                profile_url='',
                company_host=None,
            )
        self.assertIn('profile/userinfo URL host is missing', str(ctx.exception))

    def test_assert_adapter_hosts_rejects_missing_linkedin_jwks_host(self):
        with self.assertRaises(ValueError) as ctx:
            _assert_adapter_hosts(
                slug='linkedin',
                authorize_url=f'https://www.linkedin.com/oauth/v2/authorization',
                access_token_url='https://www.linkedin.com/oauth/v2/accessToken',
                profile_url='https://api.linkedin.com/v2/userinfo',
                company_host=None,
                jwks_url=None,
            )
        self.assertIn('jwks URL host is missing', str(ctx.exception))

    def test_strict_provider_round_trips(self):
        catalog = get_provider_catalog()
        for slug in _load_e2e_slugs():
            entry = catalog.by_slug()[slug]
            with self.subTest(provider=slug):
                settings_payload = extra_settings_for_supported(slug, company_slug=self.company.slug)
                provider_id = entry.social_app_provider_id()
                if entry.allauth_id == 'openid_connect' and not provider_id:
                    provider_id = 'corp-fixture'
                app = SocialApp.objects.create(
                    provider=entry.allauth_id,
                    provider_id=provider_id,
                    name=f'strict-{slug}',
                    client_id=f'client-{slug}',
                    secret='secret',
                    key=str(settings_payload.get('key') or ''),
                    settings={**settings_payload, 'created_by_company_id': self.company.id},
                )
                app.sites.add(self.site)
                CompanyOAuthClient.objects.create(company=self.company, social_app=app, is_active=True)
                prepare_social_app_for_audit(slug, app)
                request = self.factory.get(authorize_get_path(slug))
                request.session = {}
                err = run_strict_provider_round_trip(
                    slug=slug,
                    request=request,
                    social_app=app,
                    company_id=self.company.id,
                    company_slug=self.company.slug,
                )
                self.assertIsNone(err, err)

    def test_github_callback_fetches_userinfo_once(self):
        slug = 'github'
        entry = get_provider_catalog().by_slug()[slug]
        settings_payload = extra_settings_for_supported(slug, company_slug=self.company.slug)
        app = SocialApp.objects.create(
            provider=entry.allauth_id,
            provider_id=entry.social_app_provider_id(),
            name='strict-github-calls',
            client_id='client-github',
            secret='secret',
            settings={**settings_payload, 'created_by_company_id': self.company.id},
        )
        app.sites.add(self.site)
        client = CompanyOAuthClient.objects.create(
            company=self.company,
            social_app=app,
            is_active=True,
        )
        request = self.factory.get('/api/v1/oauth/callback', {'code': 'abc'})
        request.session = {}
        spec = build_strict_spec(
            slug=slug,
            request=request,
            social_app=app,
            company_slug=self.company.slug,
        )
        calls: list[tuple[str, str]] = []
        counted = {}
        for key, handler in spec.routes.items():
            def _wrap(handler=handler, key=key):
                def _handler(http):
                    calls.append((http.command, key[2]))
                    return handler(http)

                return _handler

            counted[key] = _wrap()
        spec.routes = counted
        with strict_provider_http(spec):
            bundle = exchange_code_for_token(
                slug,
                code='abc',
                redirect_uri='https://auth.example.com/api/v1/oauth/callback',
                request=request,
                company_id=self.company.id,
                company_oauth_client_id=client.id,
            )
            fetch_provider_userinfo(
                slug,
                bundle.access_token,
                request=request,
                company_id=self.company.id,
                company_oauth_client_id=client.id,
                redirect_uri='https://auth.example.com/api/v1/oauth/callback',
            )
        self.assertEqual(
            calls,
            [
                ('POST', '/login/oauth/access_token'),
                ('GET', '/user'),
                ('GET', '/user/emails'),
            ],
        )

