"""Regional provisioning API called by the dashboard (saas-service).

Every call carries a short-lived RS256 assertion signed with the dashboard's provisioning key,
pinned on this deployment. The assertion is bound to the HTTP method, the path with query, and a
SHA-256 of the raw body. Writes need an ``Idempotency-Key``. Served only when the role is region
and a provisioning key is configured; otherwise every route answers 404.

Silent company invitations are the exception. Role ``global`` serves those two routes when
``PROVISIONING_INVITATION_COMPANY_IDS`` lists the company.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from datetime import datetime, timedelta

import jwt
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.text import slugify
from rest_framework.parsers import JSONParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from apps.authapi.magic_link import is_staff_account
from apps.authapi.oauth_user import normalize_oauth_email
from apps.companies.access import (
    accessible_companies,
    invitation_is_open,
    normalize_allowed_domains,
    set_company_access,
)
from apps.companies.models import Company, CompanyInvitation, CompanyMembership, CompanyOAuthRedirect
from apps.federation.http import FederationView
from apps.federation.models import (
    AssertionUse,
    CompanyPlan,
    ProvisionedCompany,
    ProvisioningReceipt,
    UpstreamAccount,
)
from apps.federation.role import is_global, is_region
from apps.federation.session import email_is_proven_locally
from apps.federation.signing import CLOCK_SKEW
from apps.federation.users import create_unprivileged_user

logger = logging.getLogger(__name__)
User = get_user_model()

SCOPE = 'provisioning'
MAX_LIFETIME = 300
PAGE_SIZE = 200
_KEY_RE = re.compile(r'^[A-Za-z0-9._:-]{1,200}$')
_ACCESS_MODES = {Company.ACCESS_PUBLIC, Company.ACCESS_DOMAIN, Company.ACCESS_INVITE}
_PATCH_KEYS = {'name', 'status', 'access_mode', 'allowed_email_domains'}
_MEMBER_ROLES = {'owner', 'staff'}
# Company invitations grant membership only. ``staff`` is the non-owner name used on member writes.
_INVITATION_ROLES = {'member', 'staff'}
_INVITATION_KEYS = {'email', 'role', 'expires_at', 'ttl_seconds'}
# Matches the dashboard project invitation window (saas-service ``INVITATION_DAYS``).
DEFAULT_INVITATION_TTL = timedelta(days=7)
MAX_INVITATION_TTL = timedelta(days=366)


class ProvisioningError(Exception):
    def __init__(self, status: int, code: str, detail: str, extra: dict | None = None):
        self.status = status
        self.code = code
        self.detail = detail
        self.extra = extra or {}
        super().__init__(code)

    def response(self) -> Response:
        return Response({'detail': self.detail, 'error_code': self.code, **self.extra}, status=self.status)


def provisioning_enabled() -> bool:
    return bool(
        is_region()
        and getattr(settings, 'PROVISIONING_PUBLIC_KEY', '')
        and getattr(settings, 'PROVISIONING_ISSUER', '')
        and provisioning_audience()
        and (getattr(settings, 'GLOBAL_ISSUER_URL', '') or '').strip()
    )


def invitation_company_ids() -> frozenset[int]:
    raw = getattr(settings, 'PROVISIONING_INVITATION_COMPANY_IDS', ()) or ()
    return frozenset(raw)


def invitation_provisioning_enabled() -> bool:
    """Region provisioning, or global when an invitation allowlist is configured."""
    if provisioning_enabled():
        return True
    return bool(
        is_global()
        and invitation_company_ids()
        and getattr(settings, 'PROVISIONING_PUBLIC_KEY', '')
        and getattr(settings, 'PROVISIONING_ISSUER', '')
        and provisioning_audience()
    )


def provisioning_audience() -> str:
    configured = (getattr(settings, 'PROVISIONING_AUDIENCE', '') or '').strip()
    if configured:
        return configured
    from apps.federation.parsing import hostname_of

    return hostname_of(getattr(settings, 'JWT_ISSUER', None) or '')


def b64_sha256(raw: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b'=').decode('ascii')


def verify_assertion(request) -> dict:
    header = request.headers.get('Authorization', '')
    if not header.lower().startswith('bearer '):
        raise ProvisioningError(401, 'invalid_assertion', 'A signed assertion is required.')
    token = header.split(' ', 1)[1].strip()
    try:
        unverified = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise ProvisioningError(401, 'invalid_assertion', 'Assertion was rejected.') from exc
    if unverified.get('alg') != 'RS256':
        raise ProvisioningError(401, 'invalid_assertion', 'Assertion was rejected.')
    expected_kid = (getattr(settings, 'PROVISIONING_KEY_ID', '') or '').strip()
    if expected_kid and unverified.get('kid') != expected_kid:
        raise ProvisioningError(401, 'invalid_assertion', 'Assertion was rejected.')
    try:
        claims = jwt.decode(
            token,
            settings.PROVISIONING_PUBLIC_KEY,
            algorithms=['RS256'],
            audience=provisioning_audience(),
            issuer=settings.PROVISIONING_ISSUER,
            leeway=CLOCK_SKEW,
            options={'require': ['exp', 'iat', 'iss', 'aud', 'jti', 'sub']},
        )
    except jwt.InvalidTokenError as exc:
        raise ProvisioningError(401, 'invalid_assertion', 'Assertion was rejected.') from exc
    if claims.get('scope') != SCOPE:
        raise ProvisioningError(403, 'invalid_scope', 'Assertion scope must be provisioning.')
    try:
        lifetime = int(claims['exp']) - int(claims['iat'])
    except (TypeError, ValueError) as exc:
        raise ProvisioningError(401, 'invalid_assertion', 'Assertion was rejected.') from exc
    if lifetime > MAX_LIFETIME:
        raise ProvisioningError(401, 'invalid_assertion', 'Assertion lifetime is too long.')
    if claims.get('htm') != request.method or claims.get('htu') != request.get_full_path():
        raise ProvisioningError(401, 'invalid_assertion', 'Assertion is not for this request.')
    if claims.get('bh') != b64_sha256(request.body or b''):
        raise ProvisioningError(401, 'invalid_assertion', 'Assertion does not match the body.')
    jti = str(claims['jti'])[:128]
    try:
        with transaction.atomic():
            AssertionUse.objects.create(jti=jti, idempotency_key=_header_key(request) or '')
    except IntegrityError as exc:
        logger.info('rejected replayed provisioning assertion')
        raise ProvisioningError(401, 'assertion_replayed', 'Assertion was already used.') from exc
    return claims


def _header_key(request) -> str:
    return (request.headers.get('Idempotency-Key') or '').strip()


class _ProvisioningView(FederationView):
    authentication_classes = []
    permission_classes = [AllowAny]
    parser_classes = [JSONParser]

    def _enabled(self) -> bool:
        return provisioning_enabled()

    def _run(self, request, work, *, write: bool):
        if not self._enabled():
            return Response(status=404)
        try:
            verify_assertion(request)
            if not write:
                return work()
            return _idempotent(request, work)
        except ProvisioningError as exc:
            return exc.response()

    def _body(self, request) -> dict:
        raw = request.body or b''
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise ProvisioningError(400, 'invalid_request', 'Body must be JSON.') from exc
        if not isinstance(data, dict):
            raise ProvisioningError(400, 'invalid_request', 'Body must be a JSON object.')
        return data


def _idempotent(request, work) -> Response:
    key = _header_key(request)
    if not _KEY_RE.fullmatch(key):
        raise ProvisioningError(400, 'idempotency_key_required', 'Idempotency-Key is required.')
    request_hash = hashlib.sha256(
        request.method.encode() + b' ' + request.get_full_path().encode() + b'\n' + (request.body or b'')
    ).hexdigest()
    existing = ProvisioningReceipt.objects.filter(idempotency_key=key).first()
    if existing is not None:
        if existing.body_hash != request_hash:
            raise ProvisioningError(
                409, 'idempotency_conflict', 'Idempotency-Key was already used for a different request.'
            )
        return Response(existing.response_body, status=existing.status_code)
    try:
        with transaction.atomic():
            response = work()
            if 200 <= response.status_code < 300:
                ProvisioningReceipt.objects.create(
                    idempotency_key=key,
                    body_hash=request_hash,
                    status_code=response.status_code,
                    response_body=response.data,
                )
    except IntegrityError:
        existing = ProvisioningReceipt.objects.filter(idempotency_key=key).first()
        if existing is not None and existing.body_hash == request_hash:
            return Response(existing.response_body, status=existing.status_code)
        raise ProvisioningError(409, 'conflict', 'The request conflicts with existing data.')
    return response


class ProvisioningCompaniesView(_ProvisioningView):
    def get(self, request):
        def work():
            if request.GET.get('linked') != 'shellui':
                raise ProvisioningError(400, 'invalid_request', 'linked=shellui is required.')
            try:
                after = int(request.GET.get('after') or 0)
            except ValueError as exc:
                raise ProvisioningError(400, 'invalid_request', 'after must be an integer.') from exc
            rows = list(
                ProvisionedCompany.objects.select_related('company')
                .filter(company_id__gt=after)
                .order_by('company_id')[: PAGE_SIZE + 1]
            )
            more = len(rows) > PAGE_SIZE
            rows = rows[:PAGE_SIZE]
            next_url = None
            if more:
                next_url = request.build_absolute_uri(
                    f'{request.path}?linked=shellui&after={rows[-1].company_id}'
                )
            return Response({'results': [_summary(row) for row in rows], 'next': next_url})

        return self._run(request, work, write=False)

    def post(self, request):
        return self._run(request, lambda: _create(self._body(request)), write=True)


class ProvisioningCompanyView(_ProvisioningView):
    def get(self, request, company_id: int):
        return self._run(request, lambda: Response(_detail(_provisioned(company_id))), write=False)

    def patch(self, request, company_id: int):
        return self._run(request, lambda: _update(_provisioned(company_id), self._body(request)), write=True)

    def delete(self, request, company_id: int):
        return self._run(request, lambda: _schedule_deletion(_provisioned(company_id)), write=True)


class ProvisioningCompanyInvitationsView(_ProvisioningView):
    def _enabled(self) -> bool:
        return invitation_provisioning_enabled()

    def post(self, request, company_id: int):
        return self._run(
            request,
            lambda: _provision_invitation(_invitation_company(company_id), self._body(request)),
            write=True,
        )


class ProvisioningCompanyInvitationView(_ProvisioningView):
    def _enabled(self) -> bool:
        return invitation_provisioning_enabled()

    def delete(self, request, company_id: int, email: str):
        return self._run(
            request,
            lambda: _withdraw_invitation(_invitation_company(company_id), email),
            write=True,
        )


class ProvisioningCompanyMembersView(_ProvisioningView):
    def post(self, request, company_id: int):
        return self._run(
            request,
            lambda: _add_member(_provisioned(company_id), self._body(request)),
            write=True,
        )


class ProvisioningCompanyMemberView(_ProvisioningView):
    def patch(self, request, company_id: int, global_subject: str):
        return self._run(
            request,
            lambda: _set_member_role(_provisioned(company_id), global_subject, self._body(request)),
            write=True,
        )

    def delete(self, request, company_id: int, global_subject: str):
        return self._run(
            request,
            lambda: _remove_member(_provisioned(company_id), global_subject),
            write=True,
        )


class ProvisioningTransferOwnershipView(_ProvisioningView):
    def post(self, request, company_id: int):
        return self._run(
            request,
            lambda: _transfer_ownership(_provisioned(company_id), self._body(request)),
            write=True,
        )


class ProvisioningLimitsView(_ProvisioningView):
    def put(self, request, company_id: int):
        return self._run(request, lambda: _put_limits(_provisioned(company_id), self._body(request)), write=True)


class CompanyPlanView(FederationView):
    """Limits and status for regional services. Members of the company only."""

    permission_classes = [IsAuthenticated]

    def get(self, request, company_id: int):
        if not is_region():
            return Response(status=404)
        company = accessible_companies(request.user).filter(pk=company_id).first()
        if company is None:
            return Response({'error': 'Not found.'}, status=404)
        plan = CompanyPlan.objects.filter(company=company).first()
        row = ProvisionedCompany.objects.filter(company=company).first()
        return Response(
            {
                'company_id': company.pk,
                'limits': plan.limits if plan else {},
                'limits_version': row.limits_version if row else 0,
                'status': row.status if row else ProvisionedCompany.STATUS_ACTIVE,
            }
        )


def _provisioned(company_id: int) -> ProvisionedCompany:
    row = ProvisionedCompany.objects.select_related('company').filter(company_id=company_id).first()
    if row is None:
        raise ProvisioningError(404, 'not_found', 'Company not found.')
    return row


def _invitation_company(company_id: int) -> Company:
    """A provisioned company, or one listed in ``PROVISIONING_INVITATION_COMPANY_IDS``."""
    row = ProvisionedCompany.objects.select_related('company').filter(company_id=company_id).first()
    if row is not None:
        return row.company
    if company_id in invitation_company_ids():
        company = Company.objects.filter(pk=company_id).first()
        if company is not None:
            return company
    raise ProvisioningError(404, 'not_found', 'Company not found.')


def _summary(row: ProvisionedCompany) -> dict:
    return {
        'id': str(row.company_id),
        'global_company_id': row.global_company_id,
        'name': row.company.name,
        'status': row.status,
        'plan': row.plan,
        'limits_version': row.limits_version,
    }


def _detail(row: ProvisionedCompany) -> dict:
    owners = set(row.company.owners.values_list('pk', flat=True))
    subjects = list(
        UpstreamAccount.objects.filter(user_id__in=owners, issuer=_global_issuer())
        .order_by('pk')
        .values_list('sub', flat=True)
    )
    return {
        **_summary(row),
        'access_mode': row.company.access_mode,
        'allowed_email_domains': list(row.company.allowed_email_domains or []),
        'owners': [{'subject': sub} for sub in subjects],
    }


def _global_issuer() -> str:
    return (getattr(settings, 'GLOBAL_ISSUER_URL', '') or '').strip().rstrip('/')


def _string(data: dict, key: str, *, max_length: int, required: bool = True) -> str:
    value = data.get(key)
    if value is None and not required:
        return ''
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > max_length:
        raise ProvisioningError(400, 'invalid_request', f'{key} is required (max {max_length} characters).')
    return value.strip()


def _require_access_mode(mode) -> None:
    if not isinstance(mode, str) or mode not in _ACCESS_MODES:
        raise ProvisioningError(400, 'invalid_request', 'access_mode must be public, domain, or invite.')


def _email_domains(value) -> list[str]:
    """Lowercase domains with no ``@``. Rejects anything that is not a domain string."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ProvisioningError(400, 'invalid_request', 'allowed_email_domains must be a list of domains.')
    raw: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ProvisioningError(400, 'invalid_request', 'allowed_email_domains must be a list of domains.')
        domain = item.strip().lower().lstrip('@').rstrip('.')
        if (
            not domain
            or '@' in domain
            or '/' in domain
            or any(ch.isspace() for ch in domain)
            or len(domain) > 253
        ):
            raise ProvisioningError(
                400,
                'invalid_request',
                'allowed_email_domains must be lowercase domains without @.',
            )
        raw.append(domain)
    return normalize_allowed_domains(raw)


def _require_domains_for_mode(mode: str, domains: list[str]) -> None:
    if mode == Company.ACCESS_DOMAIN and not domains:
        raise ProvisioningError(400, 'invalid_request', 'Domain access mode needs at least one email domain.')


def _create(data: dict) -> Response:
    global_id = _string(data, 'global_company_id', max_length=64)
    name = _string(data, 'name', max_length=255)
    plan = _string(data, 'plan', max_length=64, required=False)
    access_mode = data.get('access_mode') or Company.ACCESS_PUBLIC
    _require_access_mode(access_mode)
    domains = _email_domains(data.get('allowed_email_domains')) if 'allowed_email_domains' in data else []
    _require_domains_for_mode(access_mode, domains)
    owner = data.get('owner')
    if not isinstance(owner, dict):
        raise ProvisioningError(400, 'invalid_request', 'owner is required.')
    subject = _string(owner, 'subject', max_length=255)
    email = normalize_oauth_email(_string(owner, 'email', max_length=254))
    if '@' not in email:
        raise ProvisioningError(400, 'invalid_request', 'owner.email is invalid.')
    if owner.get('email_verified') is not True:
        raise ProvisioningError(403, 'email_not_verified', 'The owner email is not verified.')
    full_name = owner.get('name') if isinstance(owner.get('name'), str) else ''

    existing = ProvisionedCompany.objects.filter(global_company_id=global_id).first()
    if existing is not None:
        raise ProvisioningError(
            409, 'company_exists', 'A company with this global_company_id exists.', {'id': str(existing.company_id)}
        )
    user, created = _owner_user(subject=subject, email=email, full_name=full_name)
    company = Company(
        name=name,
        slug=_unique_slug(name),
        access_mode=access_mode,
        allowed_email_domains=domains,
    )
    company.save()
    ProvisionedCompany.objects.create(company=company, global_company_id=global_id, plan=plan)
    set_company_access(company, user, enabled=True)
    company.owners.add(user)
    for base_url in getattr(settings, 'PROVISIONING_DEFAULT_REDIRECTS', []) or []:
        CompanyOAuthRedirect.objects.get_or_create(company=company, base_url=base_url, defaults={'is_active': True})
    if created:
        from apps.actions.user_hooks import emit_user_account_created

        emit_user_account_created(company, user, source='provisioning')
    row = ProvisionedCompany.objects.select_related('company').get(company=company)
    return Response(_detail(row), status=201)


def _owner_user(*, subject: str, email: str, full_name: str, email_verified: bool | None = None):
    """Owner linked by global subject. Never staff, never sets staff flags.

    ``email_verified`` is None when the caller does not check. When it is set, an existing
    local account is linked by email only if the global address is verified (``True``) and
    this server also saw its owner prove the address. Otherwise it is refused, because an
    address a person merely typed or a company identity provider asserted proves nothing.
    """
    issuer = _global_issuer()
    link = UpstreamAccount.objects.select_related('user').filter(issuer=issuer, sub=subject).first()
    if link is not None:
        user = link.user
        created = False
    else:
        user = User.objects.filter(email__iexact=email).order_by('pk').first()
        created = user is None
        if user is None:
            user = create_unprivileged_user(email=email, full_name=full_name)
        elif UpstreamAccount.objects.filter(user=user, issuer=issuer).exists():
            raise ProvisioningError(409, 'subject_mismatch', 'The owner email is linked to another subject.')
        elif email_verified is not None:
            if email_verified is not True:
                raise ProvisioningError(409, 'email_not_verified', 'The email is not verified on the global server.')
            if not email_is_proven_locally(user):
                raise ProvisioningError(
                    409, 'regional_email_not_verified', 'The existing account on this region has an unproven email.'
                )
    if not user.is_active:
        raise ProvisioningError(409, 'user_inactive', 'The owner account is inactive.')
    if is_staff_account(user):
        raise ProvisioningError(409, 'user_is_staff', 'Staff accounts cannot be provisioned as owners.')
    if link is None:
        UpstreamAccount.objects.create(user=user, issuer=issuer, sub=subject, email=email)
    return user, created


def _unique_slug(name: str) -> str:
    base = (slugify(name) or 'company')[:200]
    slug = base
    suffix = 1
    while Company.objects.filter(slug=slug).exists():
        suffix += 1
        slug = f'{base}-{suffix}'
    return slug


def _update(row: ProvisionedCompany, data: dict) -> Response:
    if not data or set(data) - _PATCH_KEYS:
        raise ProvisioningError(
            400,
            'invalid_request',
            'Only name, status, access_mode, and allowed_email_domains can be changed.',
        )
    company = row.company
    company_fields: list[str] = []
    if 'name' in data:
        company.name = _string(data, 'name', max_length=255)
        company_fields.append('name')
    if 'access_mode' in data or 'allowed_email_domains' in data:
        mode = data.get('access_mode') if 'access_mode' in data else company.access_mode
        _require_access_mode(mode)
        if 'allowed_email_domains' in data:
            domains = _email_domains(data.get('allowed_email_domains'))
        else:
            domains = list(company.allowed_email_domains or [])
        _require_domains_for_mode(mode, domains)
        if 'access_mode' in data:
            company.access_mode = mode
            company_fields.append('access_mode')
        if 'allowed_email_domains' in data:
            company.allowed_email_domains = domains
            company_fields.append('allowed_email_domains')
    if company_fields:
        company.save(update_fields=company_fields)
    if 'status' in data:
        status = data.get('status')
        if status not in {ProvisionedCompany.STATUS_ACTIVE, ProvisionedCompany.STATUS_SUSPENDED}:
            raise ProvisioningError(400, 'invalid_request', 'status must be active or suspended.')
        if row.status == ProvisionedCompany.STATUS_DELETING:
            raise ProvisioningError(409, 'company_deleting', 'The company is scheduled for deletion.')
        row.status = status
        row.save(update_fields=['status', 'updated_at'])
    return Response(_detail(row))


def _member_role(company: Company, user) -> str:
    if company.owners.filter(pk=user.pk).exists():
        return 'owner'
    return 'staff'


def _member_body(user, subject: str, role: str) -> dict:
    return {
        'global_subject': subject,
        'email': user.email or '',
        'name': (user.get_full_name() or '').strip(),
        'role': role,
        'status': 'active',
    }


def _member_user(company: Company, subject: str):
    link = (
        UpstreamAccount.objects.select_related('user')
        .filter(issuer=_global_issuer(), sub=subject)
        .first()
    )
    if link is None or not CompanyMembership.objects.filter(company=company, user=link.user).exists():
        raise ProvisioningError(404, 'not_found', 'Member not found.')
    return link.user


def _add_member(row: ProvisionedCompany, data: dict) -> Response:
    email = normalize_oauth_email(_string(data, 'email', max_length=254))
    if '@' not in email:
        raise ProvisioningError(400, 'invalid_request', 'email is invalid.')
    role = data.get('role') or 'staff'
    if role not in _MEMBER_ROLES:
        raise ProvisioningError(400, 'invalid_request', 'role must be owner or staff.')
    subject = _string(data, 'global_subject', max_length=255)
    full_name = data.get('name') if isinstance(data.get('name'), str) else ''
    if 'name' in data and not isinstance(data.get('name'), str):
        raise ProvisioningError(400, 'invalid_request', 'name must be a string.')
    company = row.company
    issuer = _global_issuer()
    linked = UpstreamAccount.objects.select_related('user').filter(issuer=issuer, sub=subject).first()
    known = linked.user if linked is not None else User.objects.filter(email__iexact=email).order_by('pk').first()
    already = known is not None and CompanyMembership.objects.filter(company=company, user=known).exists()
    if already and role != 'owner':
        raise ProvisioningError(409, 'member_exists', 'That person is already a member.')
    with transaction.atomic():
        user, _created = _owner_user(
            subject=subject, email=email, full_name=full_name, email_verified=data.get('email_verified') is True
        )
        set_company_access(company, user, enabled=True)
        if role == 'owner':
            company.owners.add(user)
        if linked is None and not _created:
            _audit_link(company, user, subject)
    return Response(_member_body(user, subject, _member_role(company, user)), status=200 if already else 201)


def _audit_link(company: Company, user, subject: str) -> None:
    """Record in the event log that an existing account was linked to a global one."""
    from apps.actions.emit import emit_event_if_rules
    from apps.actions.identity_payloads import user_event_payload

    payload = user_event_payload(user, source='provisioning')
    payload['global_subject'] = subject
    emit_event_if_rules('identity.user.linked', company, payload)


def _set_member_role(row: ProvisionedCompany, subject: str, data: dict) -> Response:
    if set(data) - {'role'}:
        raise ProvisioningError(400, 'invalid_request', 'Only role can be changed.')
    role = data.get('role')
    if role not in _MEMBER_ROLES:
        raise ProvisioningError(400, 'invalid_request', 'role must be owner or staff.')
    company = row.company
    user = _member_user(company, subject)
    with transaction.atomic():
        locked = Company.objects.select_for_update().get(pk=company.pk)
        is_owner = locked.owners.filter(pk=user.pk).exists()
        if is_owner and role != 'owner' and locked.owners.count() <= 1:
            raise ProvisioningError(409, 'last_owner', 'A project needs at least one owner.')
        if role == 'owner':
            locked.owners.add(user)
        elif is_owner:
            locked.owners.remove(user)
    return Response(_member_body(user, subject, _member_role(company, user)))


def _remove_member(row: ProvisionedCompany, subject: str) -> Response:
    company = row.company
    user = _member_user(company, subject)
    with transaction.atomic():
        locked = Company.objects.select_for_update().get(pk=company.pk)
        if locked.owners.filter(pk=user.pk).exists() and locked.owners.count() <= 1:
            raise ProvisioningError(409, 'last_owner', 'A project needs at least one owner.')
        locked.owners.remove(user)
        CompanyMembership.objects.filter(company=locked, user=user).delete()
        _revoke_member_credentials(locked, user)
    return Response({'global_subject': subject, 'status': 'removed'})


def _transfer_ownership(row: ProvisionedCompany, data: dict) -> Response:
    if set(data) - {'global_subject', 'from_subject'}:
        raise ProvisioningError(400, 'invalid_request', 'global_subject and from_subject are required.')
    target_subject = _string(data, 'global_subject', max_length=255)
    from_subject = _string(data, 'from_subject', max_length=255)
    if target_subject == from_subject:
        raise ProvisioningError(400, 'invalid_request', 'Choose another member.')
    company = row.company
    target = _member_user(company, target_subject)
    source = _member_user(company, from_subject)
    with transaction.atomic():
        locked = Company.objects.select_for_update().get(pk=company.pk)
        if not locked.owners.filter(pk=source.pk).exists():
            raise ProvisioningError(400, 'invalid_request', 'from_subject is not an owner.')
        locked.owners.add(target)
        locked.owners.remove(source)
        if locked.owners.count() < 1:
            raise ProvisioningError(409, 'last_owner', 'A project needs at least one owner.')
    return Response(
        {
            'global_subject': target_subject,
            'from_subject': from_subject,
            'owners': [
                {'subject': sub}
                for sub in UpstreamAccount.objects.filter(
                    user_id__in=company.owners.values_list('pk', flat=True),
                    issuer=_global_issuer(),
                )
                .order_by('pk')
                .values_list('sub', flat=True)
            ],
        }
    )


def _revoke_member_credentials(company: Company, user) -> None:
    """Drop this company's refresh sessions and personal access tokens for ``user``."""
    from apps.authapi.models import PersonalAccessToken, RefreshTokenSession

    now = timezone.now()
    RefreshTokenSession.objects.filter(user=user, company=company, revoked_at__isnull=True).update(revoked_at=now)
    PersonalAccessToken.objects.filter(user=user, company=company, revoked_at__isnull=True).update(revoked_at=now)


def _put_limits(row: ProvisionedCompany, data: dict) -> Response:
    version = data.get('version')
    limits = data.get('limits')
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ProvisioningError(400, 'invalid_request', 'version must be a positive integer.')
    cleaned = clean_limits(limits)
    if version < row.limits_version:
        raise ProvisioningError(409, 'stale_version', 'A newer limits version is stored.')
    CompanyPlan.objects.update_or_create(company=row.company, defaults={'limits': cleaned})
    row.limits_version = version
    row.save(update_fields=['limits_version', 'updated_at'])
    return Response({'id': str(row.company_id), 'version': version, 'limits': cleaned})


def _schedule_deletion(row: ProvisionedCompany) -> Response:
    """Flag for deletion. The purge job (every 60 seconds) removes the company and its data."""
    from apps.companies.deletion import request_company_deletion

    request_company_deletion(row.company)
    row.refresh_from_db()
    return Response(_summary(row), status=202)


def clean_limits(value) -> dict:
    if not isinstance(value, dict):
        raise ProvisioningError(400, 'invalid_request', 'limits must be an object.')
    if len(json.dumps(value)) > 4000:
        raise ProvisioningError(400, 'invalid_request', 'limits is too large.')
    cleaned: dict = {}
    for key, item in value.items():
        if not isinstance(key, str) or not key or len(key) > 64:
            raise ProvisioningError(400, 'invalid_request', 'Invalid limits key.')
        if item is None or isinstance(item, (bool, int)) or (isinstance(item, str) and len(item) <= 200):
            cleaned[key] = item
        else:
            raise ProvisioningError(400, 'invalid_request', 'Limit values must be strings, integers, booleans or null.')
    return cleaned


def _invitation_email(value: str) -> str:
    email = value.strip().lower()
    if (
        not email
        or len(email) > 254
        or email.count('@') != 1
        or email.startswith('@')
        or email.endswith('@')
        or any(ch.isspace() for ch in email)
        or any(ch in email for ch in '/?#%')
    ):
        raise ProvisioningError(400, 'invalid_request', 'email is invalid.')
    return email


def _invitation_role(data: dict) -> None:
    """Reject owner and admin. Invitations never grant those roles."""
    if 'role' not in data:
        return
    role = data.get('role')
    if not isinstance(role, str) or role.strip().lower() not in _INVITATION_ROLES:
        raise ProvisioningError(400, 'invalid_request', 'role must be member or staff.')


def _explicit_expiry(data: dict, now: datetime) -> datetime | None:
    """``expires_at`` or ``ttl_seconds`` from the body. ``None`` when both are omitted."""
    has_at = 'expires_at' in data
    has_ttl = 'ttl_seconds' in data
    if has_at and has_ttl:
        raise ProvisioningError(400, 'invalid_request', 'Send expires_at or ttl_seconds, not both.')
    if has_ttl:
        ttl = data.get('ttl_seconds')
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 1:
            raise ProvisioningError(400, 'invalid_request', 'ttl_seconds must be a positive integer.')
        if ttl > int(MAX_INVITATION_TTL.total_seconds()):
            raise ProvisioningError(400, 'invalid_request', 'ttl_seconds is too long.')
        return now + timedelta(seconds=ttl)
    if not has_at:
        return None
    raw = data.get('expires_at')
    if not isinstance(raw, str) or not raw.strip():
        raise ProvisioningError(400, 'invalid_request', 'expires_at must be an ISO-8601 datetime.')
    parsed = parse_datetime(raw.strip())
    if parsed is None:
        raise ProvisioningError(400, 'invalid_request', 'expires_at must be an ISO-8601 datetime.')
    if timezone.is_naive(parsed):
        raise ProvisioningError(400, 'invalid_request', 'expires_at must include a timezone.')
    if parsed <= now:
        raise ProvisioningError(400, 'invalid_request', 'expires_at must be in the future.')
    if parsed > now + MAX_INVITATION_TTL:
        raise ProvisioningError(400, 'invalid_request', 'expires_at is too far in the future.')
    return parsed


def _invitation_body(invitation: CompanyInvitation) -> dict:
    return {
        'id': invitation.pk,
        'email': invitation.email,
        'role': 'member',
        'status': invitation.status,
        'expires_at': invitation.expires_at.isoformat() if invitation.expires_at else None,
    }


def _active_member_body(email: str) -> dict:
    return {'email': email, 'role': 'member', 'status': 'active'}


def _enabled_member(company: Company, email: str) -> bool:
    return CompanyMembership.objects.filter(
        company=company,
        is_enabled=True,
        user__email__iexact=email,
    ).exists()


def _provision_invitation(company: Company, data: dict) -> Response:
    """Store a pending invitation and send nothing. The dashboard already emailed the person."""
    if not data or set(data) - _INVITATION_KEYS:
        raise ProvisioningError(
            400,
            'invalid_request',
            'Only email, role, expires_at, and ttl_seconds are accepted.',
        )
    email = _invitation_email(_string(data, 'email', max_length=254))
    _invitation_role(data)
    now = timezone.now()
    explicit = _explicit_expiry(data, now)
    with transaction.atomic():
        locked = Company.objects.select_for_update().filter(pk=company.pk).first()
        if locked is None:
            raise ProvisioningError(404, 'not_found', 'Company not found.')
        if _enabled_member(locked, email):
            return Response(_active_member_body(email), status=200)
        pending = (
            CompanyInvitation.objects.select_for_update()
            .filter(company=locked, email=email, status=CompanyInvitation.STATUS_PENDING)
            .first()
        )
        if pending is not None:
            expiry = explicit
            if expiry is None and pending.expires_at is not None and not invitation_is_open(pending, now=now):
                expiry = now + DEFAULT_INVITATION_TTL
            if expiry is not None and pending.expires_at != expiry:
                pending.expires_at = expiry
                pending.save(update_fields=['expires_at'])
            return Response(_invitation_body(pending), status=200)
        try:
            with transaction.atomic():
                invitation = CompanyInvitation.objects.create(
                    company=locked,
                    email=email,
                    expires_at=explicit or (now + DEFAULT_INVITATION_TTL),
                )
        except IntegrityError:
            invitation = CompanyInvitation.objects.get(
                company=locked,
                email=email,
                status=CompanyInvitation.STATUS_PENDING,
            )
            return Response(_invitation_body(invitation), status=200)
    return Response(_invitation_body(invitation), status=201)


def _withdraw_invitation(company: Company, email: str) -> Response:
    """Delete pending invitations for this email. Enabled members stay enabled."""
    address = _invitation_email(email)
    with transaction.atomic():
        pending = CompanyInvitation.objects.filter(
            company=company,
            email=address,
            status=CompanyInvitation.STATUS_PENDING,
        )
        removed = pending.count()
        pending.delete()
    return Response({'email': address, 'status': 'withdrawn', 'removed': removed})
