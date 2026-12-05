"""Regional Django admin: Connect with Shellui on the global identity, and no password sign-in."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import jwt
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from shellui_django.admin_sso.models import AdminSsoLink
from shellui_django.admin_sso.views import SESSION_KEY

from apps.actions.models import EventLog
from apps.authapi.jwks import build_jwks_document, generate_rsa_key_pair, load_signing_key

User = get_user_model()

GLOBAL = 'https://id.global.example'
CLIENT_ID = 'identity-admin-eu'
BASE_DIR = Path(__file__).resolve().parents[3]

_private, _public = generate_rsa_key_pair(2048)
_signing = load_signing_key(private_pem=_private, public_pem=_public)
SSO = {
    'enabled': True,
    'issuer': GLOBAL,
    'client_id': CLIENT_ID,
    'client_secret': 'test-client-secret',
    'jwks': build_jwks_document(_signing),
    'redirect_uri': '',
    'token_base_url': 'http://identity:8000',
}


def _id_token(nonce: str, **overrides) -> str:
    now = int(time.time())
    claims = {
        'iss': GLOBAL,
        'aud': CLIENT_ID,
        'sub': '7',
        'iat': now,
        'exp': now + 300,
        'auth_time': now,
        'nonce': nonce,
        'email': 'ops@shellui.test',
        'amr': ['pwd', 'otp'],
        'is_staff': True,
        'is_superuser': True,
    }
    claims.update(overrides)
    return jwt.encode(claims, _signing.private_pem, algorithm='RS256', headers={'kid': _signing.kid})


@override_settings(SHELLUI_ADMIN_SSO=SSO, AUTH_RATE_LIMIT_ENABLED=False)
class RegionAdminSsoTests(TestCase):
    def _sign_in_with_shellui(self, **claims):
        self.client.get('/admin/sso/start/')
        pending = self.client.session[SESSION_KEY]
        token = _id_token(pending['nonce'], **claims)
        with mock.patch('shellui_django.admin_sso.views._exchange_code', return_value=token):
            return self.client.get('/admin/sso/callback/', {'code': 'abc', 'state': pending['state']})

    def test_the_code_is_redeemed_at_the_internal_base_while_iss_stays_the_public_issuer(self):
        self.client.get('/admin/sso/start/')
        pending = self.client.session[SESSION_KEY]
        reply = mock.MagicMock()
        reply.__enter__.return_value.read.return_value = json.dumps({'id_token': _id_token(pending['nonce'])}).encode()
        opener = mock.MagicMock()
        opener.open.return_value = reply
        with mock.patch('shellui_django.admin_sso.views._jwks_opener', return_value=opener):
            response = self.client.get('/admin/sso/callback/', {'code': 'abc', 'state': pending['state']})
        self.assertEqual(opener.open.call_args.args[0].full_url, 'http://identity:8000/oauth/token')
        self.assertEqual(response['Location'], '/admin/')
        # The same token with another iss is refused: iss is checked against the public issuer.
        self.client.logout()
        self.client.get('/admin/sso/start/')
        pending = self.client.session[SESSION_KEY]
        reply.__enter__.return_value.read.return_value = json.dumps(
            {'id_token': _id_token(pending['nonce'], iss='http://identity:8000')}
        ).encode()
        with mock.patch('shellui_django.admin_sso.views._jwks_opener', return_value=opener):
            response = self.client.get('/admin/sso/callback/', {'code': 'abc', 'state': pending['state']})
        self.assertEqual(response['Location'], '/admin/login/')

    def test_login_page_is_connect_with_shellui_only(self):
        body = self.client.get('/admin/login/').content.decode()
        self.assertIn('Connect with Shellui', body)
        self.assertNotIn('id="login-form"', body)
        self.assertNotIn('name="password"', body)

    def test_a_local_staff_password_is_refused(self):
        User.objects.create_user('ops', 'ops@shellui.test', 'pw-staff', is_staff=True, is_superuser=True)
        response = self.client.post(
            '/admin/login/?next=/admin/',
            {'username': 'ops', 'password': 'pw-staff', 'next': '/admin/'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Password sign-in is turned off')
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertEqual(self.client.get('/admin/').status_code, 302)

    def test_a_local_staff_session_is_signed_out(self):
        user = User.objects.create_user('ops', 'ops@shellui.test', 'pw', is_staff=True, is_superuser=True)
        self.client.force_login(user)
        response = self.client.get('/admin/')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response['Location'].startswith('/admin/login/'))
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_global_staff_signs_in_and_reaches_the_admin(self):
        response = self._sign_in_with_shellui()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response['Location'], '/admin/')
        user = AdminSsoLink.objects.get(issuer=GLOBAL, subject='7').user
        self.assertEqual((user.is_staff, user.is_superuser), (True, True))
        self.assertFalse(user.has_usable_password())
        self.assertEqual(user.username, 'shellui-admin@7')
        self.assertEqual(self.client.session.get_expiry_age(), 3600)
        self.assertEqual(self.client.get('/admin/').status_code, 200)
        self.assertTrue(
            EventLog.objects.filter(event_type='identity.auth.login.succeeded', data__provider='shellui_admin_sso')
            .exists()
        )

    def test_the_admin_user_does_not_keep_the_global_email(self):
        self._sign_in_with_shellui()
        self.assertFalse(User.objects.filter(email__iexact='ops@shellui.test').exists())

    def test_a_regional_account_with_the_same_email_gets_no_admin(self):
        local = User.objects.create_user('ops', 'ops@shellui.test', 'pw-staff', is_staff=True, is_superuser=True)
        self._sign_in_with_shellui()
        admin_user = AdminSsoLink.objects.get(subject='7').user
        self.assertNotEqual(admin_user.pk, local.pk)
        self.client.logout()
        self.client.force_login(local)
        self.assertEqual(self.client.get('/admin/').status_code, 302)

    def test_a_signup_cannot_take_the_admin_username(self):
        from apps.federation.users import create_unprivileged_user

        taken = create_unprivileged_user(email='shellui-admin@7@shellui.test')
        self.assertNotIn('@', taken.username)
        also = create_unprivileged_user(email='shellui-7@shellui.test')
        self.assertEqual(also.username, 'shellui-7')
        self.assertEqual(self._sign_in_with_shellui()['Location'], '/admin/')
        self.assertEqual(AdminSsoLink.objects.get(subject='7').user.username, 'shellui-admin@7')

    def test_a_username_clash_is_a_refusal_not_a_500(self):
        User.objects.create_user('shellui-admin@7', 'x@shellui.test', 'pw')
        response = self._sign_in_with_shellui()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response['Location'], '/admin/')
        self.assertNotIn('_auth_user_id', self.client.session)
        follow = self.client.get('/admin/login/')
        self.assertContains(follow, 'Shellui sign-in could not be completed.')

    def test_an_account_that_is_not_staff_on_global_gets_nothing(self):
        # A regional-only account is not on global at all. Identity answers without the staff flags.
        response = self._sign_in_with_shellui(is_staff=False, is_superuser=False)
        self.assertEqual(response['Location'], '/admin/login/')
        self.assertFalse(AdminSsoLink.objects.exists())
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertEqual(self.client.get('/admin/').status_code, 302)

    def test_staff_removed_on_global_is_turned_off_at_the_next_sign_in(self):
        self._sign_in_with_shellui()
        self.client.logout()
        self._sign_in_with_shellui(is_staff=False, is_superuser=False)
        user = AdminSsoLink.objects.get(subject='7').user
        self.assertEqual((user.is_active, user.is_staff, user.is_superuser), (False, False, False))
        # Staff granted again: the documented reactivation (docs/instance-roles.md) lets the next sign-in through.
        User.objects.filter(shellui_admin_sso__subject='7').update(is_active=True)
        self.client.logout()
        self.assertEqual(self._sign_in_with_shellui()['Location'], '/admin/')

    def test_a_token_from_another_issuer_is_refused(self):
        response = self._sign_in_with_shellui(iss='https://id.region.example')
        self.assertEqual(response['Location'], '/admin/login/')
        self.assertFalse(AdminSsoLink.objects.exists())


class RegionAdminSsoOffTests(TestCase):
    @override_settings(SHELLUI_ADMIN_SSO={'enabled': False})
    def test_without_the_client_the_password_form_stays(self):
        self.assertIn('id="login-form"', self.client.get('/admin/login/').content.decode())
        self.assertEqual(self.client.get('/admin/sso/start/').status_code, 404)


class RegionAdminSsoSettingsTests(TestCase):
    def _check(self, **env):
        base = {k: v for k, v in os.environ.items() if not k.startswith(('ADMIN_SSO_', 'GLOBAL_'))}
        return subprocess.run(
            [sys.executable, 'manage.py', 'shell', '-c', 'from django.conf import settings; print(settings.SHELLUI_ADMIN_SSO)'],
            cwd=BASE_DIR,
            env={**base, 'SECRET_KEY': 'test-only-secret-key-0123456789abcdef', 'DEBUG': 'true', **env},
            capture_output=True,
            text=True,
        )

    def test_only_the_region_role_takes_a_client(self):
        done = self._check(ADMIN_SSO_CLIENT_ID=CLIENT_ID, ADMIN_SSO_CLIENT_SECRET='x')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('only for SHELLUI_INSTANCE_ROLE=region', done.stderr)

    def test_region_uses_the_global_issuer_and_a_secret_is_required(self):
        region = {'SHELLUI_INSTANCE_ROLE': 'region', 'GLOBAL_ISSUER_URL': GLOBAL, 'ADMIN_SSO_CLIENT_ID': CLIENT_ID}
        missing = self._check(**region)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('ADMIN_SSO_CLIENT_SECRET is required', missing.stderr)
        done = self._check(**region, ADMIN_SSO_CLIENT_SECRET='x', ADMIN_SSO_ISSUER='https://elsewhere.example')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f"'issuer': '{GLOBAL}'", done.stdout)
        self.assertIn(f"'token_base_url': '{GLOBAL}'", done.stdout)
        internal = self._check(**region, ADMIN_SSO_CLIENT_SECRET='x', GLOBAL_ISSUER_INTERNAL_URL='http://identity:8000')
        self.assertEqual(internal.returncode, 0, internal.stderr)
        self.assertIn("'token_base_url': 'http://identity:8000'", internal.stdout)
