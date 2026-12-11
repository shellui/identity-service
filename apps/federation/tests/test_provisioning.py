"""Regional provisioning API as saas-service calls it."""

from __future__ import annotations

import json
import uuid

import jwt
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core import mail
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.actions.models import ActionOutbox, ActionRule, EventLog
from apps.authapi.jwks import generate_rsa_key_pair
from apps.authapi.models import MagicLinkToken, PersonalAccessToken, RefreshTokenSession
from apps.companies.access import apply_company_join, is_company_access_enabled
from apps.companies.models import Company, CompanyInvitation, CompanyMembership, CompanyOAuthRedirect
from apps.federation.models import CompanyPlan, ProvisionedCompany, UpstreamAccount
from apps.federation.provisioning import DEFAULT_INVITATION_TTL, b64_sha256
from apps.federation.session import remember_verified_email
from apps.federation.signing import unix_now

User = get_user_model()

GLOBAL = 'https://id.example'
DASHBOARD = 'https://dashboard.example'
AUDIENCE = 'id.eu.example'
KID = 'dashboard-1'
BASE = '/api/v1/provisioning'


class ProvisioningApiTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.private, cls.public = generate_rsa_key_pair(2048)
        cls.other_private, _ = generate_rsa_key_pair(2048)

    def setUp(self):
        override = override_settings(
            SHELLUI_INSTANCE_ROLE='region',
            JWT_ISSUER='https://id.eu.example',
            GLOBAL_ISSUER_URL=GLOBAL,
            PROVISIONING_PUBLIC_KEY=self.public,
            PROVISIONING_KEY_ID=KID,
            PROVISIONING_ISSUER=DASHBOARD,
            PROVISIONING_AUDIENCE='',
            PROVISIONING_DEFAULT_REDIRECTS=['https://admin.eu.example'],
        )
        override.enable()
        self.addCleanup(override.disable)
        self.client = APIClient()

    def _token(self, method, path, raw: bytes, **overrides):
        now = unix_now()
        claims = {
            'iss': DASHBOARD,
            'aud': AUDIENCE,
            'sub': 'shellui-dashboard',
            'iat': now,
            'exp': now + 60,
            'jti': uuid.uuid4().hex,
            'scope': 'provisioning',
            'htm': method,
            'htu': path,
            'bh': b64_sha256(raw),
        }
        claims.update(overrides)
        return jwt.encode(claims, self.private, algorithm='RS256', headers={'kid': KID})

    def _call(self, method, path, body=None, *, key='k-1', token=None, **claim_overrides):
        raw = b'' if body is None else json.dumps(body, separators=(',', ':')).encode()
        token = token or self._token(method, path, raw, **claim_overrides)
        headers = {'HTTP_AUTHORIZATION': f'Bearer {token}'}
        if key:
            headers['HTTP_IDEMPOTENCY_KEY'] = key
        return self.client.generic(method, path, raw, content_type='application/json', **headers)

    def _create_body(self, **overrides):
        body = {
            'global_company_id': 'g-1',
            'name': 'Acme',
            'plan': 'free',
            'access_mode': 'public',
            'owner': {'subject': 'sub-1', 'email': 'ada@acme.test', 'email_verified': True, 'name': 'Ada L'},
        }
        body.update(overrides)
        return body

    def _create(self, **overrides):
        return self._call('POST', f'{BASE}/companies', self._create_body(**overrides), key='create:g-1')

    def test_create_company_owner_redirects_without_staff(self):
        response = self._create()
        self.assertEqual(response.status_code, 201, response.content)
        company = Company.objects.get(pk=int(response.json()['id']))
        self.assertEqual(company.access_mode, 'public')
        user = User.objects.get(email='ada@acme.test')
        self.assertFalse(user.is_staff or user.is_superuser)
        self.assertTrue(company.owners.filter(pk=user.pk).exists())
        self.assertTrue(UpstreamAccount.objects.filter(user=user, issuer=GLOBAL, sub='sub-1').exists())
        self.assertTrue(CompanyOAuthRedirect.objects.filter(company=company, base_url='https://admin.eu.example').exists())
        self.assertEqual(response.json()['owners'], [{'subject': 'sub-1'}])

    def test_retry_with_same_key_returns_same_result(self):
        first = self._create()
        second = self._create()
        self.assertEqual(second.status_code, 201)
        self.assertEqual(first.json(), second.json())
        self.assertEqual(Company.objects.count(), 1)

    def test_same_global_id_new_key_is_409_with_id(self):
        first = self._create()
        again = self._call('POST', f'{BASE}/companies', self._create_body(), key='create:other')
        self.assertEqual(again.status_code, 409)
        self.assertEqual(again.json()['id'], first.json()['id'])

    def test_key_reuse_with_different_body_conflicts(self):
        self._create()
        response = self._call('POST', f'{BASE}/companies', self._create_body(name='Other'), key='create:g-1')
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['error_code'], 'idempotency_conflict')

    def test_unverified_owner_creates_nothing(self):
        for flag in (False, 'true', 1, None):
            owner = {'subject': 's', 'email': 'x@acme.test', 'email_verified': flag}
            response = self._call('POST', f'{BASE}/companies', self._create_body(owner=owner), key=f'k-{flag}')
            self.assertEqual(response.status_code, 403)
        self.assertEqual(Company.objects.count(), 0)
        self.assertFalse(User.objects.exists())

    def test_existing_staff_is_refused_and_flags_unchanged(self):
        User.objects.create_user('root', 'ada@acme.test', 'pw', is_staff=True)
        response = self._create()
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['error_code'], 'user_is_staff')
        self.assertEqual(Company.objects.count(), 0)
        self.assertTrue(User.objects.get(username='root').is_staff)

    def test_body_staff_fields_are_ignored(self):
        owner = {'subject': 'sub-1', 'email': 'ada@acme.test', 'email_verified': True, 'is_staff': True, 'is_superuser': True}
        self.assertEqual(self._call('POST', f'{BASE}/companies', self._create_body(owner=owner, is_staff=True), key='k').status_code, 201)
        user = User.objects.get(email='ada@acme.test')
        self.assertFalse(user.is_staff or user.is_superuser)

    def test_assertion_checks(self):
        path = f'{BASE}/companies'
        raw = json.dumps(self._create_body(), separators=(',', ':')).encode()
        cases = {
            'wrong issuer': self._token('POST', path, raw, iss='https://evil.example'),
            'wrong audience': self._token('POST', path, raw, aud='id.ch.example'),
            'expired': self._token('POST', path, raw, iat=unix_now() - 400, exp=unix_now() - 200),
            'too long': self._token('POST', path, raw, exp=unix_now() + 3600),
            'wrong method': self._token('PATCH', path, raw),
            'wrong path': self._token('POST', f'{BASE}/companies/1', raw),
            'wrong body': self._token('POST', path, b'{}'),
            'other key': jwt.encode(
                {'iss': DASHBOARD, 'aud': AUDIENCE, 'sub': 's', 'iat': unix_now(), 'exp': unix_now() + 60,
                 'jti': 'j', 'scope': 'provisioning', 'htm': 'POST', 'htu': path, 'bh': b64_sha256(raw)},
                self.other_private, algorithm='RS256', headers={'kid': KID},
            ),
        }
        for label, token in cases.items():
            response = self.client.generic(
                'POST', path, raw, content_type='application/json',
                HTTP_AUTHORIZATION=f'Bearer {token}', HTTP_IDEMPOTENCY_KEY='k',
            )
            self.assertEqual(response.status_code, 401, label)
        scope = self._token('POST', path, raw, scope='admin')
        response = self.client.generic(
            'POST', path, raw, content_type='application/json',
            HTTP_AUTHORIZATION=f'Bearer {scope}', HTTP_IDEMPOTENCY_KEY='k',
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(Company.objects.count(), 0)

    def test_replayed_jti_is_rejected(self):
        path = f'{BASE}/companies?linked=shellui'
        token = self._token('GET', path, b'')
        self.assertEqual(self._call('GET', path, token=token, key=None).status_code, 200)
        self.assertEqual(self._call('GET', path, token=token, key=None).status_code, 401)

    def test_write_needs_idempotency_key(self):
        response = self._call('POST', f'{BASE}/companies', self._create_body(), key=None)
        self.assertEqual(response.status_code, 400)

    def test_patch_limits_delete_and_list(self):
        company_id = self._create().json()['id']
        url = f'{BASE}/companies/{company_id}'
        self.assertEqual(self._call('PATCH', url, {'name': 'Acme EU'}, key='rename').json()['name'], 'Acme EU')
        self.assertEqual(self._call('PATCH', url, {'status': 'suspended'}, key='s').json()['status'], 'suspended')
        self.assertEqual(self._call('PATCH', url, {'status': 'active'}, key='a').json()['status'], 'active')
        self.assertEqual(self._call('PATCH', url, {'is_staff': True}, key='x').status_code, 400)
        limits = self._call('PUT', f'{url}/limits', {'version': 2, 'limits': {'max_members': 5}}, key='l2')
        self.assertEqual(limits.status_code, 200)
        self.assertEqual(CompanyPlan.objects.get(company_id=company_id).limits, {'max_members': 5})
        stale = self._call('PUT', f'{url}/limits', {'version': 1, 'limits': {'max_members': 1}}, key='l1')
        self.assertEqual(stale.status_code, 409)
        listed = self._call('GET', f'{BASE}/companies?linked=shellui', key=None).json()
        self.assertEqual(listed['results'][0]['global_company_id'], 'g-1')
        self.assertEqual(listed['results'][0]['limits_version'], 2)
        self.assertIsNone(listed['next'])
        detail = self._call('GET', url, key=None).json()
        self.assertEqual(detail['owners'], [{'subject': 'sub-1'}])
        deleted = self._call('DELETE', url, key='delete:g-1')
        self.assertEqual(deleted.status_code, 202)
        self.assertEqual(ProvisionedCompany.objects.get(company_id=company_id).status, 'deleting')
        self.assertTrue(Company.all_objects.filter(pk=company_id, deletion_requested_at__isnull=False).exists())
        self.assertEqual(self._call('PATCH', url, {'status': 'active'}, key='a2').status_code, 409)
        self.assertEqual(self._call('GET', f'{BASE}/companies/999', key=None).status_code, 404)

    def test_create_stores_domains_and_domain_mode_gates_join(self):
        response = self._create(access_mode='domain', allowed_email_domains=['@Acme.TEST'])
        self.assertEqual(response.status_code, 201, response.content)
        company = Company.objects.get(pk=int(response.json()['id']))
        self.assertEqual(company.access_mode, 'domain')
        self.assertEqual(company.allowed_email_domains, ['acme.test'])
        self.assertEqual(response.json()['allowed_email_domains'], ['acme.test'])
        outsider = User.objects.create_user('out', 'ada@other.test')
        refused = apply_company_join(company, outsider, email='ada@other.test')
        self.assertFalse(refused.allowed)
        insider = User.objects.create_user('in', 'bea@acme.test')
        allowed = apply_company_join(company, insider, email='bea@acme.test')
        self.assertTrue(allowed.allowed)
        self.assertTrue(CompanyMembership.objects.filter(company=company, user=insider, is_enabled=True).exists())

    def test_domain_mode_without_a_domain_is_rejected(self):
        created = self._call(
            'POST',
            f'{BASE}/companies',
            self._create_body(access_mode='domain', allowed_email_domains=[]),
            key='domain-empty-create',
        )
        self.assertEqual(created.status_code, 400)
        self.assertEqual(Company.objects.count(), 0)
        company_id = self._create().json()['id']
        url = f'{BASE}/companies/{company_id}'
        missing = self._call('PATCH', url, {'access_mode': 'domain'}, key='domain-empty')
        self.assertEqual(missing.status_code, 400)
        self.assertEqual(Company.objects.get(pk=company_id).access_mode, 'public')

    def test_patch_access_mode_alone_or_with_name(self):
        company_id = self._create().json()['id']
        url = f'{BASE}/companies/{company_id}'
        only_access = self._call(
            'PATCH',
            url,
            {'access_mode': 'invite', 'allowed_email_domains': ['Acme.TEST']},
            key='access',
        )
        self.assertEqual(only_access.status_code, 200, only_access.content)
        self.assertEqual(only_access.json()['access_mode'], 'invite')
        self.assertEqual(only_access.json()['allowed_email_domains'], ['acme.test'])
        both = self._call(
            'PATCH',
            url,
            {'name': 'Acme EU', 'status': 'suspended', 'access_mode': 'domain'},
            key='both',
        )
        self.assertEqual(both.status_code, 200, both.content)
        self.assertEqual(both.json()['name'], 'Acme EU')
        self.assertEqual(both.json()['status'], 'suspended')
        self.assertEqual(both.json()['access_mode'], 'domain')
        bad = self._call('PATCH', url, {'access_mode': 'open'}, key='bad-mode')
        self.assertEqual(bad.status_code, 400)

    def test_members_roles_removal_and_transfer(self):
        company_id = int(self._create().json()['id'])
        url = f'{BASE}/companies/{company_id}'
        invite = {'email': 'Bea@Acme.test', 'name': 'Bea L', 'role': 'staff', 'global_subject': 'sub-2'}
        added = self._call('POST', f'{url}/members', invite, key='invite:bea')
        self.assertEqual(added.status_code, 201, added.content)
        self.assertEqual(added.json()['role'], 'staff')
        self.assertEqual(added.json()['status'], 'active')
        self.assertEqual(added.json()['global_subject'], 'sub-2')
        company = Company.objects.get(pk=company_id)
        bea = User.objects.get(email='bea@acme.test')
        self.assertFalse(bea.is_staff or bea.is_superuser)
        self.assertFalse(company.owners.filter(pk=bea.pk).exists())
        self.assertTrue(CompanyMembership.objects.filter(company=company, user=bea, is_enabled=True).exists())
        again = self._call('POST', f'{url}/members', invite, key='invite:bea')
        self.assertEqual(again.status_code, 201)
        self.assertEqual(again.json(), added.json())

        demote_owner = self._call('PATCH', f'{url}/members/sub-1', {'role': 'staff'}, key='demote-only')
        self.assertEqual(demote_owner.status_code, 409)
        self.assertEqual(demote_owner.json()['error_code'], 'last_owner')
        remove_owner = self._call('DELETE', f'{url}/members/sub-1', key='remove-only')
        self.assertEqual(remove_owner.status_code, 409)
        self.assertEqual(remove_owner.json()['error_code'], 'last_owner')

        promoted = self._call('PATCH', f'{url}/members/sub-2', {'role': 'owner'}, key='promote')
        self.assertEqual(promoted.status_code, 200, promoted.content)
        self.assertEqual(promoted.json()['role'], 'owner')
        self.assertTrue(company.owners.filter(pk=bea.pk).exists())

        ada = User.objects.get(email='ada@acme.test')
        session = RefreshTokenSession.objects.create(
            user=ada,
            company=company,
            jti='ada-jti',
            family_id=uuid.uuid4(),
            expires_at=timezone.now() + timedelta(days=1),
        )
        pat = PersonalAccessToken.objects.create(user=ada, company=company, jti='ada-pat')
        other = User.objects.create_user('other', 'cy@acme.test')
        other_pat = PersonalAccessToken.objects.create(user=other, company=company, jti='other-pat')

        transferred = self._call(
            'POST',
            f'{url}/transfer-ownership',
            {'global_subject': 'sub-2', 'from_subject': 'sub-1'},
            key='transfer',
        )
        self.assertEqual(transferred.status_code, 200, transferred.content)
        self.assertTrue(company.owners.filter(pk=bea.pk).exists())
        self.assertFalse(company.owners.filter(pk=ada.pk).exists())
        self.assertTrue(CompanyMembership.objects.filter(company=company, user=ada).exists())
        session.refresh_from_db()
        self.assertIsNone(session.revoked_at)

        removed = self._call('DELETE', f'{url}/members/sub-1', key='remove-ada')
        self.assertEqual(removed.status_code, 200, removed.content)
        self.assertEqual(removed.json()['status'], 'removed')
        self.assertFalse(CompanyMembership.objects.filter(company=company, user=ada).exists())
        session.refresh_from_db()
        pat.refresh_from_db()
        other_pat.refresh_from_db()
        self.assertIsNotNone(session.revoked_at)
        self.assertIsNotNone(pat.revoked_at)
        self.assertIsNone(other_pat.revoked_at)

    def _existing_member(self, *, role_owner=False):
        """A region-only account, as a person who signed in here before the dashboard existed."""
        company_id = int(self._create().json()['id'])
        company = Company.objects.get(pk=company_id)
        greg = User.objects.create_user(username='greg', email='greg@acme.test')
        CompanyMembership.objects.create(company=company, user=greg, is_enabled=True)
        if role_owner:
            company.owners.add(greg)
        return company, greg, f'{BASE}/companies/{company_id}/members'

    def _join(self, url, *, key, **overrides):
        body = {
            'email': 'Greg@Acme.test',
            'name': 'Greg',
            'role': 'owner',
            'global_subject': 'sub-greg',
            'email_verified': True,
            **overrides,
        }
        return self._call('POST', url, body, key=key)

    def _redeemed_link(self, email, user, *, at=None):
        return MagicLinkToken.objects.create(
            company=Company.objects.first(),
            user=user,
            email=email,
            token_hash=uuid.uuid4().hex * 2,
            redirect_to='https://x.example',
            expires_at=timezone.now(),
            consumed_at=at or timezone.now(),
        )

    def _prove(self, greg, how):
        if how == 'magic_link':
            self._redeemed_link(greg.email, greg)
        else:
            remember_verified_email(greg, greg.email)

    def _assert_linked_and_upgraded(self, how):
        company, greg, url = self._existing_member()
        self._prove(greg, how)
        response = self._join(url, key=f'join:{how}')
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()['role'], 'owner')
        self.assertTrue(UpstreamAccount.objects.filter(user=greg, issuer=GLOBAL, sub='sub-greg').exists())
        self.assertTrue(company.owners.filter(pk=greg.pk).exists())
        self.assertEqual(User.objects.filter(email__iexact='greg@acme.test').count(), 1)

    def test_a_redeemed_magic_link_proves_the_region_email(self):
        self._assert_linked_and_upgraded('magic_link')

    def test_a_recorded_verified_sign_in_proves_the_region_email(self):
        self._assert_linked_and_upgraded('sign_in_record')

    def test_existing_account_is_not_linked_without_proof_on_both_sides(self):
        company, greg, url = self._existing_member()
        unproven = self._join(url, key='join:1')
        self.assertEqual(unproven.status_code, 409)
        self.assertEqual(unproven.json()['error_code'], 'regional_email_not_verified')
        self._prove(greg, 'magic_link')
        for missing in (False, None):
            body = {'email': 'greg@acme.test', 'role': 'owner', 'global_subject': 'sub-greg'}
            if missing is False:
                body['email_verified'] = False
            refused = self._call('POST', url, body, key=f'join:{missing}')
            self.assertEqual(refused.status_code, 409, refused.content)
            self.assertEqual(refused.json()['error_code'], 'email_not_verified')
        # A token for another address, or one never redeemed, proves nothing.
        MagicLinkToken.objects.all().delete()
        self._prove(greg, 'magic_link')
        MagicLinkToken.objects.update(email='someone@else.test')
        self.assertEqual(self._join(url, key='join:other').status_code, 409)
        MagicLinkToken.objects.update(email=greg.email, consumed_at=None)
        self.assertEqual(self._join(url, key='join:unused').status_code, 409)
        self.assertFalse(UpstreamAccount.objects.filter(user=greg).exists())
        self.assertFalse(company.owners.filter(pk=greg.pk).exists())

    def test_a_link_redeemed_by_another_account_on_the_address_is_not_proof(self):
        company, greg, url = self._existing_member()
        other = User.objects.create_user(username='other', email=greg.email)
        self._redeemed_link(greg.email, other)
        response = self._join(url, key='join:other-account')
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['error_code'], 'regional_email_not_verified')
        self.assertFalse(UpstreamAccount.objects.filter(user=greg).exists())

    def test_a_link_left_by_a_deleted_account_is_not_proof_for_a_new_one(self):
        company, old, url = self._existing_member()
        self._prove(old, 'magic_link')
        old.delete()  # the token keeps its address and loses its user
        self.assertEqual(MagicLinkToken.objects.filter(user__isnull=True).count(), 1)
        new = User.objects.create_user(username='greg2', email='greg@acme.test')
        CompanyMembership.objects.create(company=company, user=new, is_enabled=True)
        response = self._join(url, key='join:new-account')
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['error_code'], 'regional_email_not_verified')
        self.assertFalse(UpstreamAccount.objects.filter(user=new).exists())
        self.assertFalse(company.owners.filter(pk=new.pk).exists())

    def test_a_link_from_before_the_account_existed_is_not_proof(self):
        company, greg, url = self._existing_member()
        self._redeemed_link(greg.email, greg, at=greg.date_joined - timedelta(days=1))
        self.assertEqual(self._join(url, key='join:old-link').status_code, 409)

    def test_linking_is_written_to_the_event_log(self):
        company, greg, url = self._existing_member()
        self._prove(greg, 'magic_link')
        self.assertEqual(self._join(url, key='join:audit').status_code, 200)
        entry = EventLog.objects.get(event_type='identity.user.linked')
        self.assertEqual((entry.company_id, entry.user_id), (company.pk, greg.pk))
        self.assertEqual(entry.data['global_subject'], 'sub-greg')
        # Promoting an account that is already linked is not a new link.
        self.assertEqual(self._join(url, key='join:audit2').status_code, 200)
        self.assertEqual(EventLog.objects.filter(event_type='identity.user.linked').count(), 1)

    def test_adding_an_existing_account_as_staff_needs_proof_too(self):
        company, greg, url = self._existing_member()
        CompanyMembership.objects.filter(user=greg).delete()
        self._prove(greg, 'magic_link')
        body = {'email': greg.email, 'role': 'staff', 'global_subject': 'sub-greg'}
        refused = self._call('POST', url, body, key='join:staff-no-flag')
        self.assertEqual(refused.status_code, 409)
        self.assertEqual(refused.json()['error_code'], 'email_not_verified')

    def test_linked_member_is_upgraded_and_staff_invites_still_conflict(self):
        company, greg, url = self._existing_member()
        UpstreamAccount.objects.create(user=greg, issuer=GLOBAL, sub='sub-greg', email=greg.email)
        staff = self._join(url, key='again:staff', role='staff', email_verified=False)
        self.assertEqual(staff.status_code, 409)
        self.assertEqual(staff.json()['error_code'], 'member_exists')
        upgraded = self._join(url, key='again:owner', email_verified=False)
        self.assertEqual(upgraded.status_code, 200, upgraded.content)
        self.assertTrue(company.owners.filter(pk=greg.pk).exists())
        owner_again = self._join(url, key='again:owner2', email_verified=False)
        self.assertEqual(owner_again.status_code, 200)

    def test_account_linked_to_another_subject_is_never_taken_over(self):
        company, greg, url = self._existing_member()
        UpstreamAccount.objects.create(user=greg, issuer=GLOBAL, sub='sub-other', email=greg.email)
        self._prove(greg, 'magic_link')
        response = self._join(url, key='join:mismatch')
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['error_code'], 'subject_mismatch')
        self.assertFalse(company.owners.filter(pk=greg.pk).exists())

    def test_disabled_without_role_or_key(self):
        for settings in ({'SHELLUI_INSTANCE_ROLE': ''}, {'SHELLUI_INSTANCE_ROLE': 'global'}, {'PROVISIONING_PUBLIC_KEY': ''}):
            with override_settings(**settings):
                for method, path in (
                    ('POST', f'{BASE}/companies'),
                    ('GET', f'{BASE}/companies?linked=shellui'),
                    ('PATCH', f'{BASE}/companies/1'),
                    ('PUT', f'{BASE}/companies/1/limits'),
                    ('DELETE', f'{BASE}/companies/1'),
                    ('POST', f'{BASE}/companies/1/members'),
                    ('PATCH', f'{BASE}/companies/1/members/sub-2'),
                    ('DELETE', f'{BASE}/companies/1/members/sub-2'),
                    ('POST', f'{BASE}/companies/1/transfer-ownership'),
                    ('POST', f'{BASE}/companies/1/invitations'),
                    ('DELETE', f'{BASE}/companies/1/invitations/ada@acme.test'),
                ):
                    self.assertEqual(self._call(method, path, {} if method != 'GET' else None).status_code, 404)

    def _invite_company(self):
        created = self._call(
            'POST',
            f'{BASE}/companies',
            self._create_body(access_mode='invite', global_company_id='g-invite'),
            key='create:invite-co',
        )
        self.assertEqual(created.status_code, 201, created.content)
        company = Company.objects.get(pk=int(created.json()['id']))
        ActionRule.objects.create(
            company=company,
            name='invited',
            event_type='identity.user.invited',
            action_kind=ActionRule.ACTION_WEBHOOK,
            enabled=True,
            config={'url': 'https://hooks.example/h', 'secret': 'whsec_test'},
        )
        return company

    def _provision_invite(self, company, body=None, *, key='invite:bea'):
        payload = {'email': 'Bea@Acme.test'}
        if body:
            payload.update(body)
        return self._call('POST', f'{BASE}/companies/{company.pk}/invitations', payload, key=key)

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_silent_invitation_sends_no_email_and_enables_verified_join(self):
        company = self._invite_company()
        before = timezone.now()
        created = self._provision_invite(company)
        self.assertEqual(created.status_code, 201, created.content)
        body = created.json()
        self.assertEqual(body['email'], 'bea@acme.test')
        self.assertEqual(body['role'], 'member')
        self.assertEqual(body['status'], 'pending')
        invitation = CompanyInvitation.objects.get(pk=body['id'])
        self.assertEqual(invitation.company, company)
        self.assertIsNone(invitation.invited_by)
        self.assertEqual(invitation.status, CompanyInvitation.STATUS_PENDING)
        self.assertGreaterEqual(invitation.expires_at, before + DEFAULT_INVITATION_TTL - timedelta(seconds=5))
        self.assertLessEqual(invitation.expires_at, timezone.now() + DEFAULT_INVITATION_TTL)
        self.assertFalse(company.owners.filter(email__iexact='bea@acme.test').exists())
        self.assertFalse(User.objects.filter(email__iexact='bea@acme.test').exists())
        self.assertEqual(len(mail.outbox), 0)
        self.assertFalse(EventLog.objects.filter(event_type='identity.user.invited').exists())
        self.assertFalse(ActionOutbox.objects.filter(event_type='identity.user.invited').exists())

        replay = self._provision_invite(company)
        self.assertEqual(replay.status_code, 201)
        self.assertEqual(replay.json(), body)
        self.assertEqual(CompanyInvitation.objects.count(), 1)

        user = User.objects.create_user(username='bea', email='bea@acme.test')
        unverified = apply_company_join(company, user, email=None)
        self.assertFalse(unverified.allowed)
        self.assertEqual(unverified.error_code, 'access_pending')
        self.assertFalse(is_company_access_enabled(company, user))
        invitation.refresh_from_db()
        self.assertEqual(invitation.status, CompanyInvitation.STATUS_PENDING)

        verified = apply_company_join(company, user, email='Bea@Acme.test')
        self.assertTrue(verified.allowed)
        self.assertTrue(is_company_access_enabled(company, user))
        self.assertFalse(company.owners.filter(pk=user.pk).exists())
        invitation.refresh_from_db()
        self.assertEqual(invitation.status, CompanyInvitation.STATUS_ACCEPTED)
        self.assertEqual(invitation.accepted_user, user)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('awaiting access', mail.outbox[0].subject)

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_withdraw_removes_pending_invite_and_leaves_enabled_members(self):
        company = self._invite_company()
        created = self._provision_invite(company)
        self.assertEqual(created.status_code, 201, created.content)
        path = f'{BASE}/companies/{company.pk}/invitations/Bea@Acme.test'
        withdrawn = self._call('DELETE', path, key='withdraw:bea')
        self.assertEqual(withdrawn.status_code, 200, withdrawn.content)
        self.assertEqual(withdrawn.json(), {'email': 'bea@acme.test', 'status': 'withdrawn', 'removed': 1})
        self.assertFalse(CompanyInvitation.objects.filter(email='bea@acme.test').exists())
        again = self._call('DELETE', path.lower(), key='withdraw:bea-2')
        self.assertEqual(again.status_code, 200, again.content)
        self.assertEqual(again.json()['removed'], 0)
        same_key = self._call('DELETE', path, key='withdraw:bea')
        self.assertEqual(same_key.status_code, 200)
        self.assertEqual(same_key.json()['removed'], 1)

        user = User.objects.create_user(username='bea', email='bea@acme.test')
        decision = apply_company_join(company, user, email='bea@acme.test')
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.error_code, 'access_pending')
        self.assertFalse(is_company_access_enabled(company, user))

        kept = User.objects.create_user(username='cy', email='cy@acme.test')
        CompanyMembership.objects.create(company=company, user=kept, is_enabled=True)
        CompanyInvitation.objects.create(company=company, email='cy@acme.test')
        accepted = CompanyInvitation.objects.create(
            company=company,
            email='ada@acme.test',
            status=CompanyInvitation.STATUS_ACCEPTED,
        )
        revoked = CompanyInvitation.objects.create(
            company=company,
            email='revoked@acme.test',
            status=CompanyInvitation.STATUS_REVOKED,
        )
        other = Company.objects.create(name='Other', slug='other-invite', access_mode=Company.ACCESS_INVITE)
        elsewhere = CompanyInvitation.objects.create(company=other, email='cy@acme.test')
        removed_member = self._call(
            'DELETE',
            f'{BASE}/companies/{company.pk}/invitations/cy@acme.test',
            key='withdraw:cy',
        )
        self.assertEqual(removed_member.status_code, 200, removed_member.content)
        self.assertEqual(removed_member.json()['removed'], 1)
        self.assertTrue(CompanyMembership.objects.filter(company=company, user=kept, is_enabled=True).exists())
        self.assertTrue(apply_company_join(company, kept, email='cy@acme.test').allowed)
        self.assertFalse(company.owners.filter(pk=kept.pk).exists())
        accepted.refresh_from_db()
        revoked.refresh_from_db()
        elsewhere.refresh_from_db()
        self.assertEqual(accepted.status, CompanyInvitation.STATUS_ACCEPTED)
        self.assertEqual(revoked.status, CompanyInvitation.STATUS_REVOKED)
        self.assertEqual(elsewhere.status, CompanyInvitation.STATUS_PENDING)
        revoked_user = User.objects.create_user(username='rev', email='revoked@acme.test')
        revoked_decision = apply_company_join(company, revoked_user, email='revoked@acme.test')
        self.assertEqual(revoked_decision.error_code, 'invitation_revoked')
        self.assertFalse(is_company_access_enabled(company, revoked_user))

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_enabled_member_and_refresh_are_idempotent_successes(self):
        company = self._invite_company()
        member = User.objects.create_user(username='bea', email='bea@acme.test')
        CompanyMembership.objects.create(company=company, user=member, is_enabled=True)
        active = self._provision_invite(company, key='invite:active')
        self.assertEqual(active.status_code, 200, active.content)
        self.assertEqual(active.json(), {'email': 'bea@acme.test', 'role': 'member', 'status': 'active'})
        self.assertFalse(CompanyInvitation.objects.filter(email='bea@acme.test').exists())
        self.assertEqual(mail.outbox, [])

        CompanyMembership.objects.filter(user=member).update(is_enabled=False)
        first = self._provision_invite(company, {'ttl_seconds': 3600}, key='invite:ttl')
        self.assertEqual(first.status_code, 201, first.content)
        stored = first.json()['expires_at']
        untouched = self._provision_invite(company, key='invite:same-window')
        self.assertEqual(untouched.status_code, 200, untouched.content)
        self.assertEqual(untouched.json()['expires_at'], stored)
        self.assertEqual(CompanyInvitation.objects.filter(email='bea@acme.test').count(), 1)
        later = (timezone.now() + timedelta(days=3)).replace(microsecond=0)
        refreshed = self._provision_invite(
            company,
            {'expires_at': later.isoformat()},
            key='invite:refresh',
        )
        self.assertEqual(refreshed.status_code, 200, refreshed.content)
        self.assertEqual(refreshed.json()['status'], 'pending')
        self.assertEqual(refreshed.json()['role'], 'member')
        invitation = CompanyInvitation.objects.get(email='bea@acme.test')
        self.assertEqual(invitation.expires_at, later)
        self.assertEqual(len(mail.outbox), 0)
        self.assertFalse(EventLog.objects.filter(event_type='identity.user.invited').exists())

        staff = self._provision_invite(company, {'role': 'staff'}, key='invite:staff')
        self.assertEqual(staff.status_code, 200, staff.content)
        self.assertEqual(staff.json()['role'], 'member')
        self.assertFalse(company.owners.filter(pk=member.pk).exists())

        CompanyInvitation.objects.filter(pk=invitation.pk).update(expires_at=timezone.now() - timedelta(minutes=1))
        renewed = self._provision_invite(company, key='invite:renew')
        self.assertEqual(renewed.status_code, 200, renewed.content)
        invitation.refresh_from_db()
        self.assertGreater(invitation.expires_at, timezone.now() + DEFAULT_INVITATION_TTL - timedelta(minutes=1))
        blocked = apply_company_join(company, member, email=None)
        self.assertEqual(blocked.error_code, 'access_pending')
        invitation.expires_at = timezone.now() - timedelta(seconds=1)
        invitation.save(update_fields=['expires_at'])
        expired = apply_company_join(company, member, email='bea@acme.test')
        self.assertEqual(expired.error_code, 'access_pending')
        self.assertFalse(is_company_access_enabled(company, member))
        invitation.refresh_from_db()
        self.assertEqual(invitation.status, CompanyInvitation.STATUS_PENDING)

    def test_invitation_auth_role_and_idempotency_errors(self):
        company = self._invite_company()
        url = f'{BASE}/companies/{company.pk}/invitations'
        missing_key = self._call('POST', url, {'email': 'bea@acme.test'}, key=None)
        self.assertEqual(missing_key.status_code, 400)
        self.assertEqual(missing_key.json()['error_code'], 'idempotency_key_required')
        self.assertFalse(CompanyInvitation.objects.exists())

        created = self._provision_invite(company, {'role': 'member'})
        self.assertEqual(created.status_code, 201, created.content)
        conflict = self._provision_invite(company, {'role': 'staff'}, key='invite:bea')
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(conflict.json()['error_code'], 'idempotency_conflict')
        self.assertEqual(CompanyInvitation.objects.count(), 1)

        for role in ('owner', 'admin', 'Owner'):
            refused = self._provision_invite(company, {'email': 'new@acme.test', 'role': role}, key=f'bad:{role}')
            self.assertEqual(refused.status_code, 400, role)
            self.assertEqual(refused.json()['error_code'], 'invalid_request')
        self.assertFalse(CompanyInvitation.objects.filter(email='new@acme.test').exists())
        self.assertFalse(company.owners.exclude(email__iexact='ada@acme.test').exists())

        both = self._provision_invite(
            company,
            {'email': 'new@acme.test', 'expires_at': '2026-12-18T00:00:00+00:00', 'ttl_seconds': 60},
            key='bad:both',
        )
        self.assertEqual(both.status_code, 400)
        past = self._provision_invite(
            company,
            {'email': 'new@acme.test', 'expires_at': '2020-01-01T00:00:00+00:00'},
            key='bad:past',
        )
        self.assertEqual(past.status_code, 400)
        naive = self._provision_invite(
            company,
            {'email': 'new@acme.test', 'expires_at': '2026-12-18T00:00:00'},
            key='bad:naive',
        )
        self.assertEqual(naive.status_code, 400)
        self.assertFalse(CompanyInvitation.objects.filter(email='new@acme.test').exists())

        raw = json.dumps({'email': 'bea@acme.test'}, separators=(',', ':')).encode()
        token = self._token('POST', url, raw)
        first = self._call('POST', url, {'email': 'bea@acme.test'}, key='replay:1', token=token)
        self.assertEqual(first.status_code, 200, first.content)
        replayed = self._call('POST', url, {'email': 'bea@acme.test'}, key='replay:2', token=token)
        self.assertEqual(replayed.status_code, 401)
        self.assertEqual(replayed.json()['error_code'], 'assertion_replayed')

        delete_url = f'{url}/bea@acme.test'
        self.assertEqual(self._call('DELETE', delete_url, key=None).status_code, 400)
        self.assertEqual(self._call('POST', f'{BASE}/companies/999/invitations', {'email': 'a@b.co'}, key='missing').status_code, 404)
        self.assertEqual(self._call('DELETE', f'{BASE}/companies/999/invitations/a@b.co', key='missing-del').status_code, 404)
        self.assertTrue(CompanyInvitation.objects.filter(email='bea@acme.test', status='pending').exists())

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend')
    def test_global_allowlist_invites_a_company_that_is_not_provisioned(self):
        company = Company.objects.create(
            name='Dashboard',
            slug='global-dashboard',
            access_mode=Company.ACCESS_INVITE,
        )
        other = Company.objects.create(name='Other', slug='not-listed', access_mode=Company.ACCESS_INVITE)
        self.assertFalse(ProvisionedCompany.objects.filter(company=company).exists())
        with override_settings(
            SHELLUI_INSTANCE_ROLE='global',
            GLOBAL_ISSUER_URL='',
            PROVISIONING_INVITATION_COMPANY_IDS=frozenset({company.pk}),
        ):
            url = f'{BASE}/companies/{company.pk}/invitations'
            bare = self.client.post(url, data=b'{}', content_type='application/json')
            self.assertEqual(bare.status_code, 401)
            self.assertEqual(bare.json()['error_code'], 'invalid_assertion')
            missing_key = self._call('POST', url, {'email': 'bea@dash.test'}, key=None)
            self.assertEqual(missing_key.status_code, 400)
            self.assertEqual(missing_key.json()['error_code'], 'idempotency_key_required')

            created = self._call('POST', url, {'email': 'Bea@Dash.test'}, key='global:bea')
            self.assertEqual(created.status_code, 201, created.content)
            self.assertEqual(created.json()['email'], 'bea@dash.test')
            self.assertEqual(created.json()['status'], 'pending')
            self.assertEqual(len(mail.outbox), 0)
            self.assertFalse(EventLog.objects.filter(event_type='identity.user.invited').exists())
            invitation = CompanyInvitation.objects.get(company=company, email='bea@dash.test')
            self.assertEqual(invitation.status, CompanyInvitation.STATUS_PENDING)

            user = User.objects.create_user(username='bea', email='bea@dash.test')
            decision = apply_company_join(company, user, email='bea@dash.test')
            self.assertTrue(decision.allowed)
            self.assertTrue(is_company_access_enabled(company, user))
            invitation.refresh_from_db()
            self.assertEqual(invitation.status, CompanyInvitation.STATUS_ACCEPTED)

            waiting = self._call('POST', url, {'email': 'cy@dash.test'}, key='global:cy')
            self.assertEqual(waiting.status_code, 201, waiting.content)
            withdrawn = self._call('DELETE', f'{url}/cy@dash.test', key='global:withdraw-cy')
            self.assertEqual(withdrawn.status_code, 200, withdrawn.content)
            self.assertEqual(withdrawn.json()['removed'], 1)
            cy = User.objects.create_user(username='cy', email='cy@dash.test')
            blocked = apply_company_join(company, cy, email='cy@dash.test')
            self.assertEqual(blocked.error_code, 'access_pending')
            self.assertFalse(is_company_access_enabled(company, cy))
            self.assertTrue(is_company_access_enabled(company, user))

            refused = self._call(
                'POST',
                f'{BASE}/companies/{other.pk}/invitations',
                {'email': 'no@dash.test'},
                key='global:other',
            )
            self.assertEqual(refused.status_code, 404)
            self.assertEqual(refused.json()['error_code'], 'not_found')
            self.assertFalse(CompanyInvitation.objects.filter(company=other).exists())

            members = self._call(
                'POST',
                f'{BASE}/companies/{company.pk}/members',
                {'email': 'bea@dash.test', 'role': 'staff', 'global_subject': 'sub-bea'},
                key='global:member',
            )
            self.assertEqual(members.status_code, 404)
            listed = self._call('GET', f'{BASE}/companies?linked=shellui', key=None)
            self.assertEqual(listed.status_code, 404)

    def test_invitation_allowlist_does_not_open_other_provisioning_routes(self):
        listed = Company.objects.create(name='Listed', slug='listed-co', access_mode=Company.ACCESS_INVITE)
        hidden = Company.objects.create(name='Hidden', slug='hidden-co', access_mode=Company.ACCESS_INVITE)
        with override_settings(PROVISIONING_INVITATION_COMPANY_IDS=frozenset({listed.pk})):
            created = self._call(
                'POST',
                f'{BASE}/companies/{listed.pk}/invitations',
                {'email': 'bea@listed.test'},
                key='listed:invite',
            )
            self.assertEqual(created.status_code, 201, created.content)
            self.assertFalse(ProvisionedCompany.objects.filter(company=listed).exists())
            members = self._call(
                'POST',
                f'{BASE}/companies/{listed.pk}/members',
                {'email': 'bea@listed.test', 'role': 'staff', 'global_subject': 'sub-bea'},
                key='listed:member',
            )
            self.assertEqual(members.status_code, 404)
            self.assertEqual(members.json()['error_code'], 'not_found')
            self.assertFalse(CompanyMembership.objects.filter(company=listed).exists())
            refused = self._call(
                'POST',
                f'{BASE}/companies/{hidden.pk}/invitations',
                {'email': 'bea@hidden.test'},
                key='hidden:invite',
            )
            self.assertEqual(refused.status_code, 404)
            self.assertEqual(refused.json()['error_code'], 'not_found')
            self.assertFalse(CompanyInvitation.objects.filter(company=hidden).exists())

    def test_htu_keeps_at_and_plus_literal(self):
        company_id = int(self._create(access_mode='invite', global_company_id='g-path').json()['id'])
        email = 'ada+tag@acme.test'
        collection = f'{BASE}/companies/{company_id}/invitations'
        path = f'{collection}/{email}'
        created = self._call('POST', collection, {'email': email}, key='path:plus')
        self.assertEqual(created.status_code, 201, created.content)

        encoded = f'{BASE}/companies/{company_id}/invitations/ada%2Btag%40acme.test'
        token = self._token('DELETE', encoded, b'')
        encoded_call = self.client.generic(
            'DELETE',
            encoded,
            b'',
            content_type='application/json',
            HTTP_AUTHORIZATION=f'Bearer {token}',
            HTTP_IDEMPOTENCY_KEY='path:encoded',
        )
        self.assertEqual(encoded_call.status_code, 401, encoded_call.content)
        self.assertEqual(encoded_call.json()['error_code'], 'invalid_assertion')
        self.assertTrue(
            CompanyInvitation.objects.filter(company_id=company_id, email=email, status='pending').exists()
        )

        withdrawn = self._call('DELETE', path, key='path:literal')
        self.assertEqual(withdrawn.status_code, 200, withdrawn.content)
        self.assertEqual(withdrawn.json()['removed'], 1)
