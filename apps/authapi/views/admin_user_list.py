"""Admin user payload assembly, including batched list reads."""

from collections.abc import Sequence

from django.core.cache import cache

from apps.companies.access import is_company_access_enabled
from apps.companies.models import Company, CompanyMembership

from .access import _is_user_company_owner
from .common import User
from .user_helpers import (
    _admin_user_group_rows,
    _admin_user_group_rows_for_users,
    _enrich_user_metadata_avatar,
    _last_seen_at_for_user,
    _preferences_payloads_for_users,
    _user_preferences_payload,
)


def _admin_user_payload(
    user: User,
    company: Company,
    *,
    is_company_owner: bool | None = None,
    is_active: bool | None = None,
    preferences: dict | None = None,
    group_rows: list[dict] | None = None,
) -> dict:
    cache_key = f"shellui:user_metadata:{user.id}"
    user_metadata = cache.get(cache_key) or {
        'name': user.get_full_name() or user.get_username(),
        'full_name': user.get_full_name() or user.get_username(),
        'avatar_url': None,
        'is_staff': bool(user.is_staff),
    }
    if is_company_owner is None:
        is_company_owner = _is_user_company_owner(user, company)
    if is_active is None:
        is_active = is_company_access_enabled(company, user)
    if preferences is None:
        preferences = _user_preferences_payload(user)
    if group_rows is None:
        group_rows = _admin_user_group_rows(user, company)
    user_metadata['is_staff'] = bool(user.is_staff)
    user_metadata['is_company_owner'] = is_company_owner
    user_metadata['is_company_admin'] = False
    user_metadata['shelluiPreferences'] = preferences
    user_metadata['groups'] = [row['display_name'] for row in group_rows]
    user_metadata['last_seen_at'] = _last_seen_at_for_user(user)
    _enrich_user_metadata_avatar(user, user_metadata)
    # `is_active` here means company membership access for this tenant (not User.is_active).
    return {
        'id': user.id,
        'email': user.email,
        'username': user.username,
        'first_name': user.first_name or '',
        'last_name': user.last_name or '',
        'is_staff': user.is_staff,
        'is_company_owner': is_company_owner,
        'is_active': is_active,
        'groups': group_rows,
        'user_metadata': user_metadata,
    }


def admin_user_payloads_for_page(users: Sequence[User], company: Company) -> list[dict]:
    """Build list payloads with one round of owner, membership, preference, and group queries."""
    user_ids = [user.pk for user in users]
    if not user_ids:
        return []

    owner_ids = set(company.owners.filter(pk__in=user_ids).values_list('pk', flat=True))
    enabled_by_user = dict(
        CompanyMembership.objects.filter(company=company, user_id__in=user_ids).values_list(
            'user_id',
            'is_enabled',
        )
    )
    preferences_by_user = _preferences_payloads_for_users(user_ids)
    groups_by_user = _admin_user_group_rows_for_users(user_ids, company)
    return [
        _admin_user_payload(
            user,
            company,
            is_company_owner=user.pk in owner_ids,
            is_active=bool(enabled_by_user.get(user.pk)),
            preferences=preferences_by_user[user.pk],
            group_rows=groups_by_user.get(user.pk, []),
        )
        for user in users
    ]
