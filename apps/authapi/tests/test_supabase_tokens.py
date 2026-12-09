"""Supabase-ready claims, per-app tokens, discovery on every role and next-key pre-publication."""

from __future__ import annotations

import os
import subprocess
import sys
from contextlib import ExitStack
from datetime import timedelta
from pathlib import Path
from unittest import mock

import jwt
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient
from rest_framework_simplejwt.backends import TokenBackend
from rest_framework_simplejwt.exceptions import InvalidToken
from rest_framework_simplejwt.settings import DEFAULTS, IMPORT_STRINGS, APISettings

from apps.agents.models import Agent
from apps.agents.tokens import build_agent_access_token, encode_access_token
from apps.authapi.app_tokens import (
    ALLOWED_ROLE_CLAIMS,
    KIND_SESSION,
    apply_supabase_claims,
    is_valid_app_id,
)
from apps.authapi.authentication import ShellUIJWTAuthentication
from apps.authapi.jwks import (
    build_jwks_document,
    generate_rsa_key_pair,
    load_signing_key,
    load_verifying_key,
    resolve_jwt_configuration,
)
from apps.authapi.models import PersonalAccessToken
from apps.authapi.refresh_sessions import denylist_access_jti, revoke_session_by_sid
from apps.authapi.tokens import ShellUIAccessToken, ShellUIAppAccessToken, ShellUIRefreshToken
from apps.authapi.views import _issue_shellui_tokens, _issue_tokens
from apps.companies.access import set_company_access
from apps.companies.models import Company

User = get_user_model()

ISSUER = 'https://id.region.test'
AUDIENCE = 'shellui'
APP_TOKEN_URL = '/api/v1/app-token'
PAT_URL = '/api/v1/personal-access-tokens'
BASE_DIR = Path(__file__).resolve().parents[3]

_PRIVATE, _PUBLIC = generate_rsa_key_pair(2048)
_SIGNING = load_signing_key(private_pem=_PRIVATE, public_pem=_PUBLIC)
_NEXT_PRIVATE, _NEXT_PUBLIC = generate_rsa_key_pair(2048)
_NEXT = load_verifying_key(public_pem=_NEXT_PUBLIC)


def _decode(token: str, *, audience: str = AUDIENCE) -> dict:
    return jwt.decode(token, _PUBLIC, algorithms=['RS256'], audience=audience, issuer=ISSUER)


class RS256Mixin:
    """Sign and verify with one RS256 key, a real issuer and the shellui audience."""

    def setUp(self):
        super().setUp()
        cache.clear()
        rs256 = APISettings(
            {
                'ALGORITHM': 'RS256',
                'SIGNING_KEY': _PRIVATE,
                'VERIFYING_KEY': _PUBLIC,
                'ISSUER': ISSUER,
                'AUDIENCE': AUDIENCE,
            },
            DEFAULTS,
            IMPORT_STRINGS,
        )
        stack = ExitStack()
        for target in (
            'apps.authapi.tokens.api_settings',
            'apps.authapi.authentication.api_settings',
            'apps.authapi.app_token_views.api_settings',
            'apps.agents.tokens.api_settings',
        ):
            stack.enter_context(mock.patch(target, rs256))
        stack.enter_context(
            mock.patch(
                'rest_framework_simplejwt.state.token_backend',
                TokenBackend('RS256', _PRIVATE, _PUBLIC, AUDIENCE, ISSUER),
            )
        )
        stack.enter_context(
            override_settings(
                JWT_ISSUER=ISSUER,
                JWT_AUDIENCE=AUDIENCE,
                JWT_ACTIVE_KEY_ID=_SIGNING.kid,
                JWT_SIGNING_KEY=_SIGNING,
                JWT_PREVIOUS_VERIFYING_KEYS=[],
                JWT_NEXT_VERIFYING_KEYS=[],
                JWT_ALGORITHM='RS256',
                JWT_ACCEPT_HS256_LEGACY=False,
            )
        )
        self.addCleanup(stack.close)


class TokenFixtureMixin(RS256Mixin):
    def setUp(self):
        super().setUp()
        self.client = APIClient()
        self.company = Company.objects.create(name='Acme', slug='acme-supabase')
        self.user = User.objects.create_user(
            username='ada', email='ada@acme.test', password='unused', first_name='Ada'
        )
        set_company_access(self.company, self.user, enabled=True)
        self.company.members.add(self.user)

    def session(self) -> dict:
        return _issue_shellui_tokens(self.user, self.company)

    def bearer(self, token: str) -> None:
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {token}')

    def mint(self, token: str, app_id='acme/kanban'):
        self.bearer(token)
        return self.client.post(APP_TOKEN_URL, {'app_id': app_id}, format='json')

    def create_pat(self, **body) -> dict:
        self.bearer(self.session()['access_token'])
        response = self.client.post(PAT_URL, body, format='json')
        self.assertEqual(response.status_code, 201, response.data)
        return response.data


class DiscoveryTests(RS256Mixin, TestCase):
    def _rfc8414(self) -> dict:
        response = self.client.get('/.well-known/oauth-authorization-server')
        self.assertEqual(response.status_code, 200)
        return response.json()

    def _assert_document(self):
        response = self.client.get('/.well-known/openid-configuration')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Cache-Control'], 'public, max-age=900')
        doc = response.json()
        self.assertEqual(doc['issuer'], ISSUER)
        self.assertEqual(doc['jwks_uri'], f'{ISSUER}/.well-known/jwks.json')
        self.assertEqual(doc['id_token_signing_alg_values_supported'], ['RS256'])
        self.assertIn('role', doc['claims_supported'])
        for key, value in self._rfc8414().items():
            self.assertEqual(doc[key], value, key)
        return doc

    def test_standalone_serves_discovery(self):
        self._assert_document()

    @override_settings(SHELLUI_INSTANCE_ROLE='region')
    def test_region_serves_discovery(self):
        self._assert_document()

    def test_issuer_equals_minted_token_iss(self):
        company = Company.objects.create(name='Iss', slug='iss-co')
        user = User.objects.create_user(username='iss', email='iss@acme.test', password='unused')
        set_company_access(company, user, enabled=True)
        token = _issue_shellui_tokens(user, company)['access_token']
        doc = self._assert_document()
        self.assertEqual(_decode(token)['iss'], doc['issuer'])

    @override_settings(OIDC_DISCOVERY_ENABLED=False)
    def test_off_switch_on_standalone_and_region(self):
        self.assertEqual(self.client.get('/.well-known/openid-configuration').status_code, 404)
        with override_settings(SHELLUI_INSTANCE_ROLE='region'):
            self.assertEqual(self.client.get('/.well-known/openid-configuration').status_code, 404)

    @override_settings(OIDC_DISCOVERY_ENABLED=False, SHELLUI_INSTANCE_ROLE='global')
    def test_off_switch_does_not_touch_global(self):
        response = self.client.get('/.well-known/openid-configuration')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['issuer'], ISSUER)


class IssuerTrailingSlashTests(SimpleTestCase):
    def test_production_refuses_issuer_with_trailing_slash(self):
        env = {
            'PATH': os.environ.get('PATH', ''),
            'DEBUG': 'false',
            'SECRET_KEY': 'k' * 30 + 'Zq9!x7#Lm2@Vb5$Nc8%Rt1^Yw4&Hp6*J',
            'REDIS_URL': 'redis://redis:6379/0',
            'JWT_ISSUER': 'https://id.example.com/',
            'JWT_AUDIENCE': 'shellui',
            'JWT_PRIVATE_KEY': _PRIVATE,
        }
        result = subprocess.run(
            [sys.executable, 'manage.py', 'check'],
            cwd=BASE_DIR,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('JWT_ISSUER must not end with "/"', result.stderr)


class SessionClaimTests(TokenFixtureMixin, TestCase):
    def _assert_session_access(self, token: str, *, role: bool):
        self.assertEqual(jwt.get_unverified_header(token)['kid'], _SIGNING.kid)
        claims = _decode(token)
        self.assertEqual(claims['aud'], AUDIENCE)
        self.assertEqual(claims['token_type'], 'access')
        self.assertEqual(claims['sub'], str(self.user.pk))
        self.assertEqual(claims['sub'], str(claims['user_id']))
        if role:
            self.assertEqual(claims['role'], 'authenticated')
        else:
            self.assertNotIn('role', claims)
        return claims

    def _assert_refresh(self, token: str):
        claims = _decode(token)
        self.assertEqual(claims['token_type'], 'refresh')
        self.assertNotIn('role', claims)
        self.assertNotIn('sub', claims)
        # The simplejwt copy path: an access token built from this refresh token has no role.
        self.assertNotIn('role', ShellUIRefreshToken(token).access_token.payload)

    def test_session_tokens_carry_sub_and_role_by_default(self):
        pair = self.session()
        self._assert_session_access(pair['access_token'], role=True)
        self._assert_refresh(pair['refresh_token'])

    def test_legacy_social_login_tokens(self):
        pair = _issue_tokens(self.user, self.company)
        self._assert_session_access(pair['access'], role=True)
        self._assert_refresh(pair['refresh'])

    @override_settings(JWT_ROLE_ON_SESSION_TOKENS_DISABLED=True)
    def test_operator_can_turn_role_off_on_session_tokens(self):
        pair = self.session()
        self._assert_session_access(pair['access_token'], role=False)
        self._assert_refresh(pair['refresh_token'])

    def _refresh(self, refresh_token: str) -> dict:
        response = self.client.post(
            '/api/v1/token?grant_type=refresh_token', {'refresh_token': refresh_token}, format='json'
        )
        self.assertEqual(response.status_code, 200, response.data)
        return response.data

    def test_refreshed_access_token_follows_the_setting(self):
        first = self.session()
        second = self._refresh(first['refresh_token'])
        self._assert_session_access(second['access_token'], role=True)
        self._assert_refresh(second['refresh_token'])
        with override_settings(JWT_ROLE_ON_SESSION_TOKENS_DISABLED=True):
            third = self._refresh(second['refresh_token'])
        self._assert_session_access(third['access_token'], role=False)
        self._assert_refresh(third['refresh_token'])

    def test_role_on_a_refresh_token_is_never_copied(self):
        refresh = ShellUIRefreshToken.for_user(self.user)
        refresh['role'] = 'authenticated'
        self.assertNotIn('role', refresh.access_token.payload)

    def test_claim_helper_refuses_refresh_tokens(self):
        with self.assertRaises(ValueError):
            apply_supabase_claims(ShellUIRefreshToken.for_user(self.user), self.user, KIND_SESSION)

    def test_shellui_still_accepts_session_tokens(self):
        self.bearer(self.session()['access_token'])
        self.assertEqual(self.client.get('/api/v1/user').status_code, 200)


class RoleValueTests(TokenFixtureMixin, TestCase):
    def test_only_authenticated_or_empty_is_allowed(self):
        self.assertEqual(ALLOWED_ROLE_CLAIMS, frozenset({'authenticated', ''}))
        for bad in ('service_role', 'anon', 'postgres', 'Authenticated'):
            with self.subTest(bad=bad), override_settings(JWT_ROLE_CLAIM=bad):
                with self.assertRaises(ValueError):
                    self.session()

    @override_settings(JWT_ROLE_CLAIM='')
    def test_empty_role_claim_leaves_role_off_everywhere(self):
        self.assertNotIn('role', _decode(self.session()['access_token']))
        self.assertNotIn('role', _decode(self.create_pat()['access_token']))
        minted = self.mint(self.session()['access_token'])
        self.assertNotIn('role', _decode(minted.data['access_token'], audience='app:acme/kanban'))

    def test_settings_refuse_another_role(self):
        env = {'PATH': os.environ.get('PATH', ''), 'DEBUG': 'true', 'SECRET_KEY': 'x', 'JWT_ROLE_CLAIM': 'service_role'}
        result = subprocess.run(
            [sys.executable, 'manage.py', 'check'], cwd=BASE_DIR, env=env, capture_output=True, text=True
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('JWT_ROLE_CLAIM must be "authenticated" or empty', result.stderr)

    def test_agent_tokens_have_no_role(self):
        agent = Agent.objects.create(
            company=self.company,
            name='Agent',
            created_by=self.user,
            services_allowed=['identity'],
            access_mode=Agent.ACCESS_ASK,
            read_level=Agent.READ_SAFE,
        )
        resource = f'https://ai.test/c/{self.company.id}/mcp'
        self.assertNotIn('role', build_agent_access_token(agent, resource=resource))
        token = encode_access_token(agent, resource=resource)
        self.assertNotIn('role', jwt.decode(token, options={'verify_signature': False}))


class PersonalAccessTokenTests(TokenFixtureMixin, TestCase):
    def test_plain_pat_carries_role_and_sub_and_still_works(self):
        row = self.create_pat(name='ci')
        claims = _decode(row['access_token'])
        self.assertEqual(claims['aud'], AUDIENCE)
        self.assertEqual(claims['token_type'], 'access')
        self.assertEqual(claims['role'], 'authenticated')
        self.assertEqual(claims['sub'], str(self.user.pk))
        self.assertEqual(claims['pat_id'], row['id'])
        self.assertIsNone(row['app_id'])
        self.bearer(row['access_token'])
        self.assertEqual(self.client.get(PAT_URL).status_code, 200)

    def test_pat_bound_to_an_app(self):
        row = self.create_pat(name='kanban', app_id='acme/kanban', read_only=True)
        token = row['access_token']
        claims = _decode(token, audience='app:acme/kanban')
        self.assertEqual(claims['aud'], 'app:acme/kanban')
        self.assertEqual(claims['token_type'], 'app_access')
        self.assertEqual(claims['role'], 'authenticated')
        self.assertEqual(claims['pat_id'], row['id'])
        self.assertTrue(claims['pat_ro'])
        self.assertEqual(row['app_id'], 'acme/kanban')
        self.assertEqual(PersonalAccessToken.objects.get(pk=row['id']).app_id, 'acme/kanban')
        self.bearer(token)
        self.assertEqual(self.client.get(PAT_URL).status_code, 401)

    def test_pat_with_invalid_app_id_is_refused(self):
        self.bearer(self.session()['access_token'])
        for bad in ('Acme/Kanban', 'a/b/c', 'app:files', 'a_b', '-a', 'a' * 81):
            with self.subTest(bad=bad):
                response = self.client.post(PAT_URL, {'app_id': bad}, format='json')
                self.assertEqual(response.status_code, 400)
        self.assertFalse(PersonalAccessToken.objects.exists())


class AppTokenTests(TokenFixtureMixin, TestCase):
    def test_mints_an_app_token(self):
        response = self.mint(self.session()['access_token'])
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response['Cache-Control'], 'no-store')
        body = response.data
        self.assertEqual(body['token_type'], 'Bearer')
        self.assertEqual(body['issued_token_type'], 'urn:ietf:params:oauth:token-type:access_token')
        self.assertEqual(body['audience'], 'app:acme/kanban')
        self.assertLessEqual(body['expires_in'], 300)
        token = body['access_token']
        self.assertEqual(jwt.get_unverified_header(token)['kid'], _SIGNING.kid)
        claims = _decode(token, audience='app:acme/kanban')
        self.assertEqual(claims['aud'], 'app:acme/kanban')
        self.assertIsInstance(claims['aud'], str)
        self.assertEqual(claims['iss'], ISSUER)
        self.assertEqual(claims['token_type'], 'app_access')
        self.assertEqual(claims['role'], 'authenticated')
        self.assertEqual(claims['sub'], str(self.user.pk))
        self.assertEqual(claims['company_id'], self.company.pk)
        self.assertEqual(claims['email'], 'ada@acme.test')
        self.assertEqual(claims['exp'], body['expires_at'])
        self.assertLessEqual(claims['exp'] - claims['iat'], 300)
        self.assertEqual(
            set(claims['user_metadata']), {'name', 'full_name', 'is_company_owner', 'groups'}
        )
        for absent in ('pat_id', 'is_staff', 'avatar_url', 'shelluiPreferences', 'email_verified'):
            self.assertNotIn(absent, claims)
            self.assertNotIn(absent, claims['user_metadata'])
        # Exactly what the install dialog says, plus standard JWT claims. No session marker.
        self.assertEqual(
            set(claims),
            {
                'iss', 'aud', 'exp', 'iat', 'jti', 'sub', 'role', 'token_type',
                'user_id', 'email', 'company_id', 'user_metadata',
            },
        )

    def test_single_segment_app_id(self):
        response = self.mint(self.session()['access_token'], app_id='files')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(_decode(response.data['access_token'], audience='app:files')['aud'], 'app:files')

    @override_settings(APP_TOKEN_LIFETIME=timedelta(minutes=2))
    def test_lifetime_setting(self):
        claims = _decode(self.mint(self.session()['access_token']).data['access_token'], audience='app:acme/kanban')
        self.assertEqual(claims['exp'] - claims['iat'], 120)

    def test_app_token_expires_after_its_lifetime(self):
        token = self.mint(self.session()['access_token']).data['access_token']
        # Verified 301 seconds from now (negative leeway), the token has expired.
        with self.assertRaises(jwt.ExpiredSignatureError):
            jwt.decode(
                token,
                _PUBLIC,
                algorithms=['RS256'],
                audience='app:acme/kanban',
                issuer=ISSUER,
                leeway=-301,
                options={'verify_iat': False},
            )

    def test_malformed_app_id_is_refused(self):
        token = self.session()['access_token']
        for bad in ('Acme', 'acme//kanban', 'a/b/c', '', None, 'a' * 81, '-a', 'a-', 'app:x', 'a_b', 'a b', 42):
            with self.subTest(bad=bad):
                response = self.mint(token, app_id=bad)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.data['error_code'], 'invalid_app_id')

    def test_app_id_format(self):
        self.assertTrue(is_valid_app_id('acme/kanban'))
        self.assertTrue(is_valid_app_id('a' * 80))
        self.assertFalse(is_valid_app_id('a' * 81))
        self.assertFalse(is_valid_app_id('Files'))

    def test_no_install_check(self):
        # D6: any well-formed id is minted. Backends check their own entitlements.
        self.assertEqual(self.mint(self.session()['access_token'], app_id='never-installed').status_code, 200)

    def test_refuses_without_a_token(self):
        self.assertEqual(self.client.post(APP_TOKEN_URL, {'app_id': 'files'}, format='json').status_code, 401)

    def test_refuses_an_app_token(self):
        app_token = self.mint(self.session()['access_token']).data['access_token']
        self.assertEqual(self.mint(app_token).status_code, 401)

    def test_refuses_a_refresh_token(self):
        self.assertEqual(self.mint(self.session()['refresh_token']).status_code, 401)

    def test_refuses_a_plain_pat(self):
        self.assertEqual(self.mint(self.create_pat()['access_token']).status_code, 401)

    def test_refuses_an_app_bound_pat(self):
        self.assertEqual(self.mint(self.create_pat(app_id='acme/kanban')['access_token']).status_code, 401)

    def test_refuses_an_agent_token(self):
        agent = Agent.objects.create(
            company=self.company,
            name='Agent',
            created_by=self.user,
            services_allowed=['identity'],
            access_mode=Agent.ACCESS_ASK,
            read_level=Agent.READ_SAFE,
        )
        token = encode_access_token(agent, resource=f'{ISSUER}/mcp')
        self.assertEqual(self.mint(token).status_code, 401)

    def test_refuses_a_token_without_session(self):
        access = ShellUIAccessToken.for_user(self.user)
        access['company_id'] = self.company.pk
        self.assertEqual(self.mint(str(access)).status_code, 401)

    def test_refuses_an_expired_token(self):
        with mock.patch('rest_framework_simplejwt.tokens.aware_utcnow', return_value=timezone.now() - timedelta(hours=1)):
            token = self.session()['access_token']
        self.assertEqual(self.mint(token).status_code, 401)

    def test_refuses_a_denied_jti(self):
        token = self.session()['access_token']
        claims = _decode(token)
        denylist_access_jti(claims['jti'], exp_unix=claims['exp'])
        self.assertEqual(self.mint(token).status_code, 401)

    def test_refuses_a_revoked_session(self):
        token = self.session()['access_token']
        revoke_session_by_sid(_decode(token)['sid'])
        response = self.mint(token)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data['error'], 'The session has ended.')

    def test_refuses_a_removed_member(self):
        token = self.session()['access_token']
        set_company_access(self.company, self.user, enabled=False)
        self.assertIn(self.mint(token).status_code, (401, 403))

    def test_refuses_another_company_in_the_body(self):
        other = Company.objects.create(name='Other', slug='other-co')
        set_company_access(other, self.user, enabled=True)
        self.bearer(self.session()['access_token'])
        response = self.client.post(APP_TOKEN_URL, {'app_id': 'files', 'company_id': other.pk}, format='json')
        self.assertEqual(response.status_code, 403)

    def test_refuses_a_company_being_deleted(self):
        token = self.session()['access_token']
        Company.all_objects.filter(pk=self.company.pk).update(deletion_requested_at=timezone.now())
        response = self.mint(token)
        self.assertIn(response.status_code, (403, 404))
        self.assertNotIn('access_token', response.data)

    @override_settings(AUTH_RATE_LIMITS={'app_token': {'limit': 2, 'window': 60}})
    def test_rate_limit(self):
        token = self.session()['access_token']
        self.assertEqual(self.mint(token).status_code, 200)
        self.assertEqual(self.mint(token).status_code, 200)
        self.assertEqual(self.mint(token).status_code, 429)

    @override_settings(APP_TOKENS_ENABLED=False)
    def test_off_switch(self):
        self.assertEqual(self.mint(self.session()['access_token']).status_code, 404)

    def test_backend_cannot_encode_an_app_token_with_the_shell_audience(self):
        access = ShellUIAppAccessToken.for_user(self.user)
        access['aud'] = AUDIENCE
        with self.assertRaises(ValueError):
            str(access)


class AppTokensRejectedByIdentityTests(TokenFixtureMixin, TestCase):
    ROUTES = (
        ('get', '/api/v1/user'),
        ('get', PAT_URL),
        ('get', '/api/v1/sessions'),
        ('get', '/api/v1/navigation-overlay'),
        ('post', '/api/v1/logout'),
        ('post', APP_TOKEN_URL),
        ('get', '/api/v1/users'),
        ('get', '/api/v1/mcp/agents'),
    )

    def _app_tokens(self) -> list[str]:
        minted = self.mint(self.session()['access_token']).data['access_token']
        bound = self.create_pat(app_id='acme/kanban')['access_token']
        return [minted, bound]

    def test_authenticator_rejects_app_tokens(self):
        for token in self._app_tokens():
            with self.assertRaises(InvalidToken):
                ShellUIJWTAuthentication().get_validated_token(token)

    def test_bearer_routes_answer_401(self):
        tokens = self._app_tokens()
        for method, path in self.ROUTES:
            for token in tokens:
                with self.subTest(path=path):
                    self.bearer(token)
                    response = getattr(self.client, method)(path, {}, format='json')
                    self.assertEqual(response.status_code, 401, path)


class NextKeyTests(RS256Mixin, TestCase):
    def test_next_key_is_published_after_the_active_key(self):
        with override_settings(JWT_NEXT_VERIFYING_KEYS=[_NEXT]):
            keys = self.client.get('/.well-known/jwks.json').json()['keys']
        self.assertEqual([key['kid'] for key in keys], [_SIGNING.kid, _NEXT.kid])

    def test_federation_jwks_lists_the_next_key(self):
        from apps.federation.signing import public_jwks

        with override_settings(JWT_NEXT_VERIFYING_KEYS=[_NEXT]):
            self.assertEqual([key['kid'] for key in public_jwks()['keys']], [_SIGNING.kid, _NEXT.kid])

    def test_next_key_never_signs(self):
        company = Company.objects.create(name='Rot', slug='rot-co')
        user = User.objects.create_user(username='rot', email='rot@acme.test', password='unused')
        set_company_access(company, user, enabled=True)
        with override_settings(JWT_NEXT_VERIFYING_KEYS=[_NEXT]):
            token = _issue_shellui_tokens(user, company)['access_token']
        self.assertEqual(jwt.get_unverified_header(token)['kid'], _SIGNING.kid)
        with self.assertRaises(jwt.InvalidSignatureError):
            jwt.decode(token, _NEXT_PUBLIC, algorithms=['RS256'], audience=AUDIENCE, issuer=ISSUER)

    def test_configuration_reads_the_next_key(self):
        config = resolve_jwt_configuration(
            secret_key='x',
            debug=False,
            private_key_pem=_PRIVATE,
            next_public_key_pem=_NEXT_PUBLIC,
            next_key_id='next-1',
        )
        self.assertEqual([key.kid for key in config['next_verifying_keys']], ['next-1'])
        self.assertEqual(config['active_key_id'], _SIGNING.kid)
        document = build_jwks_document(config['signing_key_obj'], [], config['next_verifying_keys'])
        self.assertEqual([key['kid'] for key in document['keys']], [_SIGNING.kid, 'next-1'])

    def test_promote_keeps_old_key_as_previous(self):
        promoted = load_signing_key(private_pem=_NEXT_PRIVATE, public_pem=_NEXT_PUBLIC)
        old = load_verifying_key(public_pem=_PUBLIC)
        document = build_jwks_document(promoted, [old], [])
        self.assertEqual([key['kid'] for key in document['keys']], [promoted.kid, old.kid])

    def test_no_next_key_by_default(self):
        config = resolve_jwt_configuration(secret_key='x', debug=False, private_key_pem=_PRIVATE)
        self.assertEqual(config['next_verifying_keys'], [])
