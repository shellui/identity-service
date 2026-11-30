"""Django admin sign-in for Shellui services (OIDC_CLIENTS entries with shellui_staff_admin)."""

from __future__ import annotations

import json
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from apps.actions.models import EventLog
from apps.authapi.models import StaffAdminGuard
from apps.authapi.staff_totp import generate_totp_secret, totp_at
from apps.federation import codes
from apps.federation.parsing import parse_oidc_clients
from apps.federation.session import COOKIE
from apps.federation.tests.test_federation import ISSUER, _CryptoMixin
from apps.federation.tests.test_oidc_shellui_login import _pkce

User = get_user_model()

ADMIN_CLIENT = 'saas-admin'
ADMIN_SECRET = 'saas-admin-secret-value'
ADMIN_REDIRECT = 'https://saas.example/admin/sso/callback/'


def _code(secret: str) -> str:
    return totp_at(secret, int(time.time()) // 30)


@override_settings(
    AUTH_RATE_LIMIT_ENABLED=False,
    STAFF_ADMIN_LOGIN_HARDENED=True,
    STAFF_ADMIN_LOCKOUT_FAILURES=3,
)
class StaffAdminSignInTests(_CryptoMixin, TestCase):
    role = 'global'

    def setUp(self):
        self.verifier, self.challenge = _pkce()
        self._enable(
            SHELLUI_INSTANCE_ROLE=self.role,
            OIDC_CLIENTS=[
                {
                    'client_id': ADMIN_CLIENT,
                    'client_secret': ADMIN_SECRET,
                    'redirect_uris': [ADMIN_REDIRECT],
                    'backchannel_logout_uri': '',
                    'shellui_account_required': False,
                    'shellui_staff_admin': True,
                },
            ],
        )
        self.client = Client()
        self.secret = generate_totp_secret()
        self.staff = User.objects.create_user('sam', 'sam@acme.test', 'secret-pass', is_staff=True)
        guard = StaffAdminGuard(user=self.staff, totp_confirmed_at=timezone.now())
        guard.set_secret(self.secret)
        guard.save()

    def _params(self, **extra):
        params = {
            'response_type': 'code',
            'client_id': ADMIN_CLIENT,
            'redirect_uri': ADMIN_REDIRECT,
            'scope': 'openid email profile',
            'state': 'state-admin',
            'nonce': 'nonce-admin',
            'code_challenge': self.challenge,
            'code_challenge_method': 'S256',
            'prompt': 'login',
        }
        params.update(extra)
        return {key: value for key, value in params.items() if value is not None}

    def _post(self, *, email='sam@acme.test', password='secret-pass', otp=None, **params):
        return self.client.post(
            '/oauth/authorize?' + urlencode(self._params(**params)),
            {'email': email, 'password': password, 'otp': _code(self.secret) if otp is None else otp},
        )

    def _token(self, code: str, **extra):
        body = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': ADMIN_REDIRECT,
            'client_id': ADMIN_CLIENT,
            'client_secret': ADMIN_SECRET,
            'code_verifier': self.verifier,
        }
        body.update(extra)
        return self.client.post('/oauth/token', data=urlencode(body), content_type='application/x-www-form-urlencoded')

    def test_page_asks_for_password_and_code(self):
        response = self.client.get('/oauth/authorize', self._params())
        self.assertEqual(response.status_code, 200, response.content)
        self.assertContains(response, 'name="otp"')
        self.assertContains(response, 'Staff accounts only')

    def test_staff_sign_in_gives_an_id_token_with_amr_and_staff_flags(self):
        response = self._post()
        self.assertEqual(response.status_code, 302, response.content)
        query = parse_qs(urlsplit(response['Location']).query)
        self.assertEqual(query['state'], ['state-admin'])
        self.assertNotIn(COOKIE, response.cookies)
        token = self._token(query['code'][0])
        self.assertEqual(token.status_code, 200, token.content)
        claims = jwt.decode(
            token.json()['id_token'],
            self.signing.public_pem,
            algorithms=['RS256'],
            audience=ADMIN_CLIENT,
            issuer=ISSUER,
        )
        self.assertEqual(claims['sub'], str(self.staff.pk))
        self.assertEqual(claims['nonce'], 'nonce-admin')
        self.assertEqual(claims['amr'], ['pwd', 'otp'])
        self.assertIs(claims['is_staff'], True)
        self.assertIs(claims['is_superuser'], False)

    def test_a_used_code_is_refused(self):
        code = _code(self.secret)
        self.assertEqual(self._post(otp=code).status_code, 302)
        again = self._post(otp=code)
        self.assertEqual(again.status_code, 400)
        self.assertContains(again, 'is wrong', status_code=400)

    def test_wrong_code_or_password_gives_no_code(self):
        for kwargs in ({'otp': '000000'}, {'password': 'nope'}, {'email': 'nobody@acme.test'}):
            response = self._post(**kwargs)
            self.assertEqual(response.status_code, 400, kwargs)
            self.assertNotIn('Location', response)

    def _last_failure(self) -> str:
        row = EventLog.objects.filter(data__provider='shellui_admin_sso').order_by('-id').first()
        return row.data.get('failure_reason') if row else ''

    def _assert_refused(self, response, reason):
        self.assertContains(response, 'cannot sign in to admin', status_code=400)
        self.assertNotIn('Location', response)
        self.assertEqual(self._last_failure(), reason)

    def test_repeated_failures_lock_the_account_with_the_same_message(self):
        for _ in range(3):
            self._post(otp='000000')
        self._assert_refused(self._post(), 'locked')

    def test_non_staff_and_unenrolled_staff_get_the_same_message(self):
        User.objects.create_user('ada', 'ada@acme.test', 'secret-pass')
        self._assert_refused(self._post(email='ada@acme.test'), 'not_staff')
        User.objects.create_user('bo', 'bo@acme.test', 'secret-pass', is_superuser=True)
        self._assert_refused(self._post(email='bo@acme.test'), 'no_authenticator')

    def test_unknown_email_is_audited(self):
        self._assert_refused(self._post(email='nobody@acme.test'), 'unknown_account')

    def test_a_code_without_amr_is_refused_at_the_token_step(self):
        payload = {
            'user_id': self.staff.pk,
            'client_id': ADMIN_CLIENT,
            'redirect_uri': ADMIN_REDIRECT,
            'nonce': 'nonce-admin',
            'sid': '',
            'code_challenge': self.challenge,
            'auth_time': int(time.time()),
        }
        self.assertEqual(self._token(codes.store_code(payload)).json(), {'error': 'invalid_grant'})

    def test_pkce_is_required_and_prompt_none_is_refused(self):
        no_pkce = self.client.get('/oauth/authorize', self._params(code_challenge=None, code_challenge_method=None))
        self.assertEqual(parse_qs(urlsplit(no_pkce['Location']).query)['error'], ['invalid_request'])
        silent = self.client.get('/oauth/authorize', self._params(prompt='none'))
        self.assertEqual(parse_qs(urlsplit(silent['Location']).query)['error'], ['login_required'])

    def test_staff_removed_before_redeem_gets_no_token(self):
        query = parse_qs(urlsplit(self._post()['Location']).query)
        User.objects.filter(pk=self.staff.pk).update(is_staff=False)
        self.assertEqual(self._token(query['code'][0]).json(), {'error': 'invalid_grant'})

    def test_wrong_verifier_gets_no_token(self):
        query = parse_qs(urlsplit(self._post()['Location']).query)
        self.assertEqual(self._token(query['code'][0], code_verifier='x' * 43).status_code, 400)


class StaffAdminSignInStandaloneTests(StaffAdminSignInTests):
    """A standalone or regional identity serves admin sign-in clients too, and nothing else."""

    role = ''

    def test_other_clients_stay_off(self):
        response = self.client.get('/oauth/authorize', self._params(client_id='region-app'))
        self.assertEqual(response.status_code, 404)


class StaffAdminSignInRegionTests(StaffAdminSignInTests):
    role = 'region'


class StaffAdminClientParsingTests(TestCase):
    def _parse(self, **extra):
        item = {'client_id': 'a', 'client_secret': 's', 'redirect_uris': ['https://a.example/cb']}
        item.update(extra)
        return parse_oidc_clients(json.dumps([item]), allow_http=False)

    def test_flag_defaults_to_false(self):
        self.assertIs(self._parse()[0]['shellui_staff_admin'], False)

    def test_flag_must_be_a_boolean_and_not_combined(self):
        with self.assertRaises(ImproperlyConfigured):
            self._parse(shellui_staff_admin='true')
        with self.assertRaises(ImproperlyConfigured):
            self._parse(shellui_staff_admin=True, shellui_account_required=True)
