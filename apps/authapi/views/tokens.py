"""JWT, session, and personal access token issuance."""

import uuid

from datetime import (
    datetime,
    timedelta,
    timezone,
)

from django.conf import settings

from allauth.socialaccount.models import SocialAccount
from rest_framework.exceptions import PermissionDenied

from apps.companies.models import Company

from ..app_tokens import (
    KIND_PAT,
    KIND_SESSION,
    app_audience,
    apply_supabase_claims,
)
from ..models import PersonalAccessToken
from ..refresh_sessions import (
    bind_access_session,
    register_refresh_session,
)
from ..tokens import (
    ShellUIAccessToken,
    ShellUIAppAccessToken,
    ShellUIRefreshToken,
)

from .common import User
from .access import _is_user_company_owner
from .user_helpers import (
    _resolve_avatar_url_for_jwt,
    _user_group_names,
    _user_preferences_payload,
)


def _resolve_auth_provider_for_jwt(
    user: User,
    oauth_provider: str | None = None,
    prior_auth_provider: str | None = None,
) -> str:
    """OAuth callback provider wins; on refresh, keep prior JWT provider (e.g. github), not 'refresh'."""
    for candidate in (oauth_provider, prior_auth_provider):
        if isinstance(candidate, str) and candidate.strip():
            p = candidate.strip().lower()
            if p != 'refresh':
                return p
    account = SocialAccount.objects.filter(user=user).order_by('pk').first()
    if account and getattr(account, 'provider', None):
        return str(account.provider).lower()
    return 'refresh'


def _resolve_token_delivery(*, request=None, stored: str | None = None) -> str:
    for candidate in (
        stored,
        request.GET.get('token_delivery') if request is not None else None,
    ):
        if isinstance(candidate, str):
            normalized = candidate.strip().lower()
            if normalized in {'code', 'fragment'}:
                return normalized
    return settings.OAUTH_TOKEN_DELIVERY


def _refuse_deleting_company(company: Company) -> None:
    """No new tokens for a company flagged for deletion."""
    from apps.companies.deletion import is_company_deleting

    if is_company_deleting(company):
        raise PermissionDenied('This company is being deleted.')


def _issue_tokens(user: User, company: Company, *, family_id: uuid.UUID | None = None) -> dict:
    _refuse_deleting_company(company)
    user_payload = {
        'id': user.id,
        'email': user.email,
        'username': user.get_username(),
        'full_name': user.get_full_name() or user.get_username(),
    }
    refresh = ShellUIRefreshToken.for_user(user)
    refresh['user'] = user_payload
    refresh['company_id'] = company.id
    session = register_refresh_session(
        user=user,
        company=company,
        refresh=refresh,
        family_id=family_id,
    )
    access = refresh.access_token
    access['user'] = user_payload
    access['company_id'] = company.id
    apply_supabase_claims(access, user, KIND_SESSION)
    bind_access_session(access=access, session_id=session.id)
    return {
        'refresh': str(refresh),
        'access': str(access),
        'user': user_payload,
    }


def _shellui_access_token_setup_claims(user: User, company: Company) -> dict:
    """Optional new-company setup window for MCP personal UIs (signed on the access token)."""
    from apps.agents.models import Agent

    now = datetime.now(timezone.utc)
    agent = (
        Agent.objects.filter(
            company=company,
            created_by=user,
            setup_company_id=company.id,
            setup_context_expires_at__gt=now,
        )
        .order_by('-setup_context_expires_at')
        .first()
    )
    if agent is None or agent.setup_context_expires_at is None:
        return {}
    return {
        'setup_context_company_id': company.id,
        'setup_expires_at': int(agent.setup_context_expires_at.timestamp()),
    }


def _issue_shellui_tokens(
    user: User,
    company: Company,
    avatar_url: str | None = None,
    *,
    oauth_provider: str | None = None,
    prior_app_metadata: dict | None = None,
    prior_auth_time: int | None = None,
    family_id: uuid.UUID | None = None,
    refresh_lifetime: timedelta | None = None,
    session_max_exp: int | None = None,
    session_kind: str = '',
    session_user_agent: str = '',
    browser_session_key: str = '',
) -> dict:
    _refuse_deleting_company(company)
    refresh = ShellUIRefreshToken.for_user(user)
    if refresh_lifetime is not None:
        refresh.set_exp(lifetime=refresh_lifetime)
    preferences = _user_preferences_payload(user)
    resolved_avatar = _resolve_avatar_url_for_jwt(user, avatar_url)
    user_metadata = {
        'name': user.get_full_name() or user.get_username(),
        'full_name': user.get_full_name() or user.get_username(),
        'avatar_url': resolved_avatar,
        'is_staff': bool(user.is_staff),
        'is_company_owner': _is_user_company_owner(user, company),
        'shelluiPreferences': preferences,
        'groups': _user_group_names(user, company),
    }
    app_meta_base = dict(prior_app_metadata) if isinstance(prior_app_metadata, dict) else {}
    prior_provider = app_meta_base.get('provider') if isinstance(app_meta_base.get('provider'), str) else None
    app_meta_base['provider'] = _resolve_auth_provider_for_jwt(
        user,
        oauth_provider=oauth_provider,
        prior_auth_provider=prior_provider,
    )
    app_metadata = app_meta_base
    access = refresh.access_token
    access['email'] = user.email
    access['company_id'] = company.id
    access['user_metadata'] = user_metadata
    access['app_metadata'] = app_metadata
    # ``sub`` is str(user.pk) on every role. On global the dashboard (saas-service) reads the same
    # subject as the id_token.
    apply_supabase_claims(access, user, KIND_SESSION)
    from apps.federation.session import email_is_verified

    # A resource server may attach existing data to an address only when it was proven.
    # On global the dashboard only lets a verified owner create a company.
    access['email_verified'] = email_is_verified(user)
    refresh['user_metadata'] = user_metadata
    refresh['company_id'] = company.id
    refresh['app_metadata'] = app_metadata
    if session_max_exp is not None:
        refresh['cli_staff_session_exp'] = int(session_max_exp)
    session = register_refresh_session(
        user=user,
        company=company,
        refresh=refresh,
        family_id=family_id,
        kind=session_kind,
        user_agent=session_user_agent,
        browser_session_key=browser_session_key,
    )
    bind_access_session(access=access, session_id=session.id)
    now_ts = int(datetime.now(timezone.utc).timestamp())
    if oauth_provider:
        auth_time = now_ts
    elif prior_auth_time is not None:
        auth_time = int(prior_auth_time)
    else:
        auth_time = now_ts
    access['auth_time'] = auth_time
    refresh['auth_time'] = auth_time
    for key, value in _shellui_access_token_setup_claims(user, company).items():
        access[key] = value
    expires_at = int(access['exp'])
    return {
        'access_token': str(access),
        'refresh_token': str(refresh),
        'token_type': 'bearer',
        'expires_in': max(0, expires_at - now_ts),
        'expires_at': expires_at,
    }


def _issue_personal_access_token(
    user: User,
    company: Company,
    *,
    read_only: bool,
    name: str = '',
    app_id: str | None = None,
) -> tuple[PersonalAccessToken, str]:
    _refuse_deleting_company(company)
    pat_id = uuid.uuid4()
    if app_id:
        # Bound to one app: only that app's backend (for example a Supabase project) accepts it.
        access = ShellUIAppAccessToken.for_user(user)
        access['aud'] = app_audience(app_id)
    else:
        access = ShellUIAccessToken.for_user(user)
    preferences = _user_preferences_payload(user)
    resolved_avatar = _resolve_avatar_url_for_jwt(user, None)
    user_metadata = {
        'name': user.get_full_name() or user.get_username(),
        'full_name': user.get_full_name() or user.get_username(),
        'avatar_url': resolved_avatar,
        'is_staff': bool(user.is_staff),
        'is_company_owner': _is_user_company_owner(user, company),
        'shelluiPreferences': preferences,
        'groups': _user_group_names(user, company),
    }
    access['email'] = user.email
    access['company_id'] = company.id
    access['user_metadata'] = user_metadata
    access['app_metadata'] = {'provider': 'personal_access_token'}
    access['pat_id'] = str(pat_id)
    access['pat_ro'] = bool(read_only)
    apply_supabase_claims(access, user, KIND_PAT)
    access.set_exp(lifetime=settings.PERSONAL_ACCESS_TOKEN_LIFETIME)
    jti = access['jti']
    row = PersonalAccessToken.objects.create(
        id=pat_id,
        company=company,
        user=user,
        jti=jti,
        read_only=read_only,
        name=(name or '')[:200],
        app_id=app_id or None,
    )
    return row, str(access)
