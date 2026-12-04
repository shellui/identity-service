"""Staff removal and account disable send staff_revoked. Ordinary logout stays events {}."""

from __future__ import annotations

import base64
import json
import uuid
from datetime import timedelta
from unittest.mock import patch

import jwt
import requests
from django.contrib.admin.sites import AdminSite
from django.contrib.auth import get_user_model
from django.db import transaction
from django.test import Client, RequestFactory, TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.authapi.account_lifecycle import delete_user_account
from apps.authapi.admin import UserAdmin
from apps.authapi.models import RefreshTokenSession
from apps.authapi.views import _issue_shellui_tokens
from apps.companies.access import set_company_access
from apps.companies.models import Company
from apps.federation.backchannel import LOGOUT_EVENT, send_backchannel_logout
from apps.federation.signing import issuer, sign_rs256
from apps.federation.tasks import LOGOUT_RETRY_DELAYS
from apps.federation.tests.test_federation import _CryptoMixin
from config.celery import app as celery_app

User = get_user_model()

STAFF_URI = 'https://saas.example/admin/sso/backchannel/'
EMAIL_URI = 'https://email.example/admin/sso/backchannel/'
REGION_URI = 'https://region.example/oauth/backchannel-logout'
ISSUER_WITH_SLASH = 'https://id.shellui.com/'


def _client(client_id: str, logout: str, *, staff: bool) -> dict:
    return {
        'client_id': client_id,
        'client_secret': f'{client_id}-secret',
        'redirect_uris': [f'https://{client_id}.example/callback'],
        'backchannel_logout_uri': logout,
        'shellui_staff_admin': staff,
        'shellui_account_required': False,
    }


def _payload(token: str) -> dict:
    segment = token.split('.')[1]
    padded = segment + ('=' * (-len(segment) % 4))
    return json.loads(base64.urlsafe_b64decode(padded))


def _admin_change_data(page) -> dict:
    form = page.context['adminform'].form
    data = {}
    for name, field in form.fields.items():
        value = form.initial.get(name, field.initial)
        if value is None:
            continue
        if isinstance(value, (list, tuple)) or hasattr(value, 'all'):
            values = value.all() if hasattr(value, 'all') else value
            data[name] = [getattr(item, 'pk', item) for item in values]
        elif hasattr(value, 'isoformat'):
            continue
        else:
            data[name] = value
    data.pop('password', None)
    return data


class StaffRevokedLogoutTests(_CryptoMixin, TestCase):
    def setUp(self):
        self._enable(
            SHELLUI_INSTANCE_ROLE='',
            JWT_ISSUER=ISSUER_WITH_SLASH,
            OIDC_CLIENTS=[
                _client('region-app', REGION_URI, staff=False),
                _client('saas-admin', STAFF_URI, staff=True),
                _client('email-admin', EMAIL_URI, staff=True),
            ],
        )
        self.user = User.objects.create_user(
            'ada',
            'ada@shellui.test',
            'pw',
            is_staff=True,
            is_active=True,
        )

    def _save(self, user, **attrs):
        for name, value in attrs.items():
            setattr(user, name, value)
        with self.captureOnCommitCallbacks(execute=True):
            user.save()

    def _tokens(self, post):
        tokens = []
        for call in post.call_args_list:
            data = call.kwargs['data']
            self.assertEqual(set(data), {'logout_token'})
            self.assertIs(call.kwargs['allow_redirects'], False)
            self.assertEqual(call.kwargs['timeout'], 3.0)
            self.assertEqual(call.kwargs['headers']['Content-Type'], 'application/x-www-form-urlencoded')
            tokens.append((call.args[0], data['logout_token']))
        return tokens

    def _assert_staff_revoked(self, token: str, *, audience: str):
        header = jwt.get_unverified_header(token)
        same_key = sign_rs256({'sub': 'key-check', 'iat': 1, 'exp': 2})
        raw = _payload(token)
        self.assertEqual(header['alg'], 'RS256')
        self.assertEqual(header['kid'], jwt.get_unverified_header(same_key)['kid'])
        self.assertEqual(header['kid'], self.signing.kid)
        self.assertIn(header['kid'], {item['kid'] for item in self.jwks['keys']})
        self.assertEqual(raw['iss'], issuer())
        self.assertEqual(raw['iss'], 'https://id.shellui.com')
        self.assertFalse(raw['iss'].endswith('/'))
        self.assertIsInstance(raw['aud'], str)
        self.assertEqual(raw['aud'], audience)
        self.assertIsInstance(raw['sub'], str)
        self.assertEqual(raw['sub'], str(self.user.pk))
        self.assertIsInstance(raw['iat'], int)
        self.assertIsInstance(raw['exp'], int)
        self.assertNotIsInstance(raw['iat'], bool)
        self.assertNotIsInstance(raw['exp'], bool)
        self.assertEqual(raw['exp'] - raw['iat'], 60)
        self.assertIsInstance(raw['jti'], str)
        self.assertTrue(raw['jti'])
        self.assertEqual(raw['events'], {LOGOUT_EVENT: {'reason': 'staff_revoked'}})
        self.assertNotIn('nonce', raw)
        claims = jwt.decode(
            token,
            self.signing.public_pem,
            algorithms=['RS256'],
            audience=audience,
            issuer='https://id.shellui.com',
        )
        self.assertEqual(claims['sub'], str(self.user.pk))

    @patch('apps.federation.backchannel.requests.post')
    def test_token_claims_and_both_service_admin_clients(self, post):
        self._save(self.user, is_staff=False)
        posted = self._tokens(post)
        self.assertEqual({url for url, _token in posted}, {STAFF_URI, EMAIL_URI})
        audiences = set()
        jtis = set()
        for url, token in posted:
            audience = 'saas-admin' if url == STAFF_URI else 'email-admin'
            self._assert_staff_revoked(token, audience=audience)
            audiences.add(_payload(token)['aud'])
            jtis.add(_payload(token)['jti'])
        self.assertEqual(audiences, {'saas-admin', 'email-admin'})
        self.assertEqual(len(jtis), 2)

    @patch('apps.federation.backchannel.requests.post')
    def test_is_active_true_to_false_sends(self, post):
        member = User.objects.create_user('mina', 'mina@shellui.test', 'pw', is_active=True)
        self._save(member, is_active=False)
        self.assertEqual(post.call_count, 2)
        self.assertEqual(_payload(post.call_args_list[0].kwargs['data']['logout_token'])['sub'], str(member.pk))

    @patch('apps.federation.backchannel.requests.post')
    def test_removing_superuser_sends_when_that_was_staff_access(self, post):
        user = User.objects.create_user('root', 'root@shellui.test', 'pw', is_superuser=True)
        self._save(user, is_superuser=False)
        self.assertEqual(post.call_count, 2)

    @patch('apps.federation.backchannel.requests.post')
    def test_no_send_for_grant_email_reactivate_or_remaining_superuser(self, post):
        member = User.objects.create_user('bea', 'bea@shellui.test', 'pw', is_active=False)
        self._save(member, is_staff=True)
        self._save(member, is_active=True)
        member.email = 'bea2@shellui.test'
        self._save(member)
        self.user.is_superuser = True
        self._save(self.user)
        self._save(self.user, is_staff=False)
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_superuser)
        self.assertFalse(self.user.is_staff)
        company = Company.objects.create(name='Acme', slug='acme-revoke')
        set_company_access(company, self.user, enabled=True)
        with self.captureOnCommitCallbacks(execute=True):
            set_company_access(company, self.user, enabled=False)
        with self.captureOnCommitCallbacks(execute=True):
            User.objects.create_user('new', 'new@shellui.test', 'pw', is_staff=True, is_active=False)
        post.assert_not_called()

    @patch('apps.federation.backchannel.requests.post')
    def test_update_fields_and_reverted_save_do_not_send(self, post):
        self.user.first_name = 'Ada'
        self.user.is_staff = False
        with self.captureOnCommitCallbacks(execute=True):
            self.user.save(update_fields=['first_name'])
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_staff)
        with self.captureOnCommitCallbacks(execute=True):
            with transaction.atomic():
                self.user.is_staff = False
                self.user.save()
                self.user.is_staff = True
                self.user.save()
        post.assert_not_called()

    @patch('apps.federation.backchannel.requests.post')
    def test_send_waits_for_on_commit(self, post):
        self.user.is_staff = False
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            self.user.save()
        post.assert_not_called()
        self.assertEqual(len(callbacks), 1)
        callbacks[0]()
        self.assertEqual(post.call_count, 2)

    @patch('apps.federation.backchannel.time.sleep')
    @patch('apps.federation.backchannel.requests.post')
    def test_http_failure_is_logged_and_the_save_stands(self, post, sleep):
        post.side_effect = requests.ConnectionError('down')
        self.user.is_active = False
        with self.assertLogs('apps.federation.backchannel', level='WARNING'):
            with self.captureOnCommitCallbacks(execute=True):
                self.user.save()
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)
        # Two staff clients, one try plus one sleep per backoff step.
        self.assertEqual(post.call_count, 2 * (len(LOGOUT_RETRY_DELAYS) + 1))
        self.assertEqual([call.args[0] for call in sleep.call_args_list], list(LOGOUT_RETRY_DELAYS) * 2)

    @patch('apps.federation.backchannel.time.sleep')
    @patch('apps.federation.backchannel.requests.post')
    def test_transient_network_error_retries_then_sends(self, post, sleep):
        post.side_effect = [requests.Timeout('slow'), requests.ConnectionError('down'), None]
        with override_settings(OIDC_CLIENTS=[_client('saas-admin', STAFF_URI, staff=True)]):
            self._save(self.user, is_staff=False)
        self.assertEqual(post.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], list(LOGOUT_RETRY_DELAYS[:2]))
        tokens = [call.kwargs['data']['logout_token'] for call in post.call_args_list]
        self.assertEqual(len(set(tokens)), 1)
        self.assertEqual(_payload(tokens[-1])['events'], {LOGOUT_EVENT: {'reason': 'staff_revoked'}})

    @patch('apps.federation.backchannel.time.sleep')
    @patch('apps.federation.backchannel.requests.post')
    def test_non_network_request_error_is_not_retried(self, post, sleep):
        post.side_effect = requests.RequestException('bad')
        with self.assertLogs('apps.federation.backchannel', level='WARNING'):
            self._save(self.user, is_active=False)
        self.assertEqual(post.call_count, 2)
        sleep.assert_not_called()

    @override_settings(CELERY_BROKER_URL='redis://broker:6379/9')
    @patch('apps.federation.tasks.send_staff_revoked_logout_task.delay')
    @patch('apps.federation.backchannel.requests.post')
    def test_broker_enqueues_the_celery_task(self, post, delay):
        self.assertIn('federation.send_staff_revoked_logout', celery_app.tasks)
        self._save(self.user, is_staff=False)
        post.assert_not_called()
        delay.assert_called_once()
        user_id, client_ids = delay.call_args.args
        self.assertEqual(user_id, self.user.pk)
        self.assertEqual(client_ids, ['saas-admin', 'email-admin'])

    @override_settings(CELERY_BROKER_URL='redis://broker:6379/9')
    @patch('apps.federation.tasks.send_staff_revoked_logout_task.delay', side_effect=RuntimeError('broker down'))
    @patch('apps.federation.backchannel.requests.post')
    def test_enqueue_failure_sends_inline(self, post, delay):
        with self.assertLogs('apps.federation.signals', level='ERROR'):
            self._save(self.user, is_staff=False)
        delay.assert_called_once()
        self.assertEqual(post.call_count, 2)

    @patch('apps.federation.backchannel.requests.post')
    def test_empty_issuer_and_missing_uri_do_not_post(self, post):
        self.user.is_staff = False
        with override_settings(JWT_ISSUER=''):
            with self.assertLogs('apps.federation.backchannel', level='WARNING'):
                with self.captureOnCommitCallbacks(execute=True):
                    self.user.save()
        post.assert_not_called()
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_staff)

    @patch('apps.federation.backchannel.requests.post')
    def test_staff_client_without_logout_uri_is_skipped(self, post):
        bare = _client('hosting-admin', '', staff=True)
        with override_settings(OIDC_CLIENTS=[bare, _client('region-app', REGION_URI, staff=False)]):
            with self.assertLogs('apps.federation.backchannel', level='WARNING') as logs:
                self._save(self.user, is_active=False)
        post.assert_not_called()
        self.assertTrue(any('empty backchannel_logout_uri' in line and 'hosting-admin' in line for line in logs.output))

    def _assert_deleted_staff_token(self, post, user_id):
        self.assertFalse(User.objects.filter(pk=user_id).exists())
        self.assertEqual(post.call_count, 2)
        raw = _payload(post.call_args.kwargs['data']['logout_token'])
        self.assertEqual(raw['sub'], str(user_id))
        self.assertEqual(raw['events'], {LOGOUT_EVENT: {'reason': 'staff_revoked'}})

    @patch('apps.federation.backchannel.requests.post')
    def test_admin_delete_model_sends_after_the_row_is_gone(self, post):
        target = User.objects.create_user('gone', 'gone@shellui.test', 'pw', is_staff=True, is_active=True)
        user_id = target.pk
        admin = UserAdmin(User, AdminSite())
        request = RequestFactory().post('/')
        request.user = self.user
        with self.captureOnCommitCallbacks(execute=True):
            admin.delete_model(request, target)
        self._assert_deleted_staff_token(post, user_id)

    @patch('apps.federation.backchannel.requests.post')
    def test_admin_delete_queryset_sends_for_staff_including_inactive(self, post):
        target = User.objects.create_user('batch', 'batch@shellui.test', 'pw', is_staff=True, is_active=True)
        plain = User.objects.create_user('plain', 'plain@shellui.test', 'pw', is_active=True)
        inactive = User.objects.create_user(
            'off', 'off@shellui.test', 'pw', is_staff=True, is_active=False
        )
        admin = UserAdmin(User, AdminSite())
        request = RequestFactory().post('/')
        request.user = self.user
        with self.captureOnCommitCallbacks(execute=True):
            admin.delete_queryset(request, User.objects.filter(pk__in=[target.pk, plain.pk, inactive.pk]))
        self.assertFalse(User.objects.filter(pk__in=[target.pk, plain.pk, inactive.pk]).exists())
        subs = {_payload(call.kwargs['data']['logout_token'])['sub'] for call in post.call_args_list}
        self.assertEqual(subs, {str(target.pk), str(inactive.pk)})
        self.assertEqual(post.call_count, 4)
        for call in post.call_args_list:
            raw = _payload(call.kwargs['data']['logout_token'])
            self.assertEqual(raw['events'], {LOGOUT_EVENT: {'reason': 'staff_revoked'}})

    @patch('apps.federation.backchannel.requests.post')
    def test_delete_inactive_staff_or_superuser_sends_after_the_row_is_gone(self, post):
        admin = UserAdmin(User, AdminSite())
        request = RequestFactory().post('/')
        request.user = self.user
        cases = (
            ('idle-staff', {'is_staff': True, 'is_superuser': False}),
            ('idle-root', {'is_staff': False, 'is_superuser': True}),
        )
        for username, flags in cases:
            post.reset_mock()
            target = User.objects.create_user(
                username, f'{username}@shellui.test', 'pw', is_active=False, **flags
            )
            user_id = target.pk
            with self.captureOnCommitCallbacks(execute=True):
                admin.delete_model(request, target)
            self._assert_deleted_staff_token(post, user_id)

    @patch('apps.federation.backchannel.requests.post')
    def test_self_service_delete_sends_after_commit(self, post):
        company = Company.objects.create(name='Erase', slug='erase-staff')
        target = User.objects.create_user('self', 'self@shellui.test', 'pw', is_staff=True, is_active=True)
        set_company_access(company, target, enabled=True)
        user_id = target.pk
        tokens = _issue_shellui_tokens(target, company=company)
        with self.captureOnCommitCallbacks(execute=True):
            response = APIClient().delete(
                '/api/v1/user',
                {'confirm': True, 'refresh_token': tokens['refresh_token']},
                HTTP_AUTHORIZATION=f'Bearer {tokens["access_token"]}',
                format='json',
            )
        self.assertEqual(response.status_code, 204, getattr(response, 'data', response.content))
        self._assert_deleted_staff_token(post, user_id)

    def _live_session(self, user, *, jti: str, hours: int = 1, revoked: bool = False):
        company = Company.objects.create(name=jti, slug=jti)
        return RefreshTokenSession.objects.create(
            user=user,
            company=company,
            jti=jti,
            family_id=uuid.uuid4(),
            expires_at=timezone.now() + timedelta(hours=hours),
            revoked_at=timezone.now() if revoked else None,
        )

    @patch('apps.federation.backchannel.requests.post')
    def test_clearing_staff_and_deleting_in_one_transaction_sends(self, post):
        user_id = self.user.pk
        with self.captureOnCommitCallbacks(execute=True):
            with transaction.atomic():
                self.user.is_staff = False
                self.user.is_superuser = False
                self.user.save()
                self.user.delete()
        self._assert_deleted_staff_token(post, user_id)

    @patch('apps.federation.backchannel.requests.post')
    def test_delete_uses_stored_staff_flags_when_the_instance_was_cleared(self, post):
        user_id = self.user.pk
        self.user.is_staff = False
        self.user.is_superuser = False
        with self.captureOnCommitCallbacks(execute=True):
            self.user.delete()
        self._assert_deleted_staff_token(post, user_id)

    @patch('apps.federation.backchannel.requests.post')
    def test_deactivating_and_deleting_in_one_transaction_sends(self, post):
        member = User.objects.create_user('mina-off', 'mina-off@shellui.test', 'pw', is_active=True)
        user_id = member.pk
        with self.captureOnCommitCallbacks(execute=True):
            with transaction.atomic():
                member.is_active = False
                member.save()
                member.delete()
        self._assert_deleted_staff_token(post, user_id)

    @patch('apps.federation.backchannel.requests.post')
    def test_delete_of_non_staff_with_a_live_session_sends(self, post):
        member = User.objects.create_user('sess', 'sess@shellui.test', 'pw')
        self._live_session(member, jti='sess-jti')
        user_id = member.pk
        with self.captureOnCommitCallbacks(execute=True):
            delete_user_account(member, source='test')
        self._assert_deleted_staff_token(post, user_id)

    @patch('apps.federation.backchannel.requests.post')
    def test_queryset_delete_of_non_staff_with_a_live_session_sends(self, post):
        member = User.objects.create_user('batch-sess', 'batch-sess@shellui.test', 'pw')
        self._live_session(member, jti='batch-sess-jti')
        user_id = member.pk
        with self.captureOnCommitCallbacks(execute=True):
            User.objects.filter(pk=user_id).delete()
        self._assert_deleted_staff_token(post, user_id)

    @patch('apps.federation.backchannel.requests.post')
    def test_restored_activation_then_delete_does_not_send(self, post):
        member = User.objects.create_user('back', 'back@shellui.test', 'pw', is_active=True)
        with self.captureOnCommitCallbacks(execute=True):
            with transaction.atomic():
                member.is_active = False
                member.save()
                member.is_active = True
                member.save()
                member.delete()
        post.assert_not_called()

    @patch('apps.federation.backchannel.requests.post')
    def test_delete_of_non_staff_without_a_live_session_does_not_send(self, post):
        member = User.objects.create_user('quiet', 'quiet@shellui.test', 'pw')
        self._live_session(member, jti='expired-jti', hours=-1)
        self._live_session(member, jti='revoked-jti', revoked=True)
        with self.captureOnCommitCallbacks(execute=True):
            member.delete()
        post.assert_not_called()

    @patch('apps.federation.backchannel.requests.post')
    def test_ordinary_logout_does_not_send_outside_the_provider_role(self, post):
        send_backchannel_logout(user=self.user)
        post.assert_not_called()

    @patch('apps.federation.backchannel.requests.post')
    def test_django_admin_clears_staff_and_active(self, post):
        operator = User.objects.create_user(
            'ops',
            'ops@shellui.test',
            'pw',
            is_staff=True,
            is_superuser=True,
        )
        admin = Client()
        admin.force_login(operator)
        for flag in ('is_staff', 'is_active'):
            post.reset_mock()
            target = User.objects.create_user(flag, f'{flag}@shellui.test', 'pw', is_staff=True, is_active=True)
            page = admin.get(f'/admin/auth/user/{target.pk}/change/')
            self.assertEqual(page.status_code, 200)
            data = _admin_change_data(page)
            # A present checkbox key checks the box, whatever the value is.
            data.pop('is_superuser', None)
            data.pop(flag, None)
            if flag == 'is_staff':
                data['is_active'] = 'on'
            else:
                data['is_staff'] = 'on'
            with self.captureOnCommitCallbacks(execute=True):
                response = admin.post(f'/admin/auth/user/{target.pk}/change/', data)
            self.assertEqual(response.status_code, 302, getattr(response, 'context', None))
            target.refresh_from_db()
            self.assertFalse(getattr(target, flag))
            self.assertEqual(post.call_count, 2)
            raw = _payload(post.call_args.kwargs['data']['logout_token'])
            self.assertEqual(raw['events'][LOGOUT_EVENT]['reason'], 'staff_revoked')
            self.assertEqual(raw['sub'], str(target.pk))


@override_settings(ALLOWED_HOSTS=['testserver'])
class OrdinaryLogoutTests(_CryptoMixin, TestCase):
    def setUp(self):
        self._enable(
            OIDC_CLIENTS=[
                _client('region-app', REGION_URI, staff=False),
                _client('saas-admin', STAFF_URI, staff=True),
            ],
        )
        self.company = Company.objects.create(name='Logout Co', slug='logout-co')
        self.user = User.objects.create_user('logout', 'logout@shellui.test', 'pw', is_staff=True)
        set_company_access(self.company, self.user, enabled=True)

    @patch('apps.federation.backchannel.requests.post')
    def test_api_logout_still_sends_empty_events(self, post):
        tokens = _issue_shellui_tokens(self.user, company=self.company)
        response = APIClient().post(
            '/api/v1/logout',
            {'refresh_token': tokens['refresh_token']},
            HTTP_AUTHORIZATION=f'Bearer {tokens["access_token"]}',
            format='json',
        )
        self.assertEqual(response.status_code, 200, getattr(response, 'data', None))
        self.assertEqual({call.args[0] for call in post.call_args_list}, {REGION_URI, STAFF_URI})
        for call in post.call_args_list:
            raw = _payload(call.kwargs['data']['logout_token'])
            self.assertEqual(raw['events'], {LOGOUT_EVENT: {}})
            self.assertNotIn('nonce', raw)
            self.assertNotIn('reason', raw['events'][LOGOUT_EVENT])
