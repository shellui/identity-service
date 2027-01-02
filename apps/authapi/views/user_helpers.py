"""User metadata, groups, and login notification helpers."""

from django.contrib.auth.signals import user_logged_in
from django.core.cache import cache
from django.core.exceptions import ObjectDoesNotExist

from allauth.socialaccount.models import SocialAccount
from apps.companies.group_graph import (
    effective_group_display_names_for_user,
    effective_group_ids_for_users,
)
from apps.companies.models import (
    Company,
    CompanyGroup,
)

from ..models import UserPreference
from ..user_activity import touch_user_last_seen

from .common import User


def _normalize_avatar_url(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _resolve_avatar_url_for_jwt(user: User, explicit: str | None = None) -> str | None:
    """Resolve profile image URL for Shellui JWT user_metadata (callback, refresh, rotation)."""
    url = _normalize_avatar_url(explicit)
    if url:
        return url
    cache_key = f"shellui:user_metadata:{user.id}"
    cached = cache.get(cache_key) or {}
    url = _normalize_avatar_url(cached.get('avatar_url') if isinstance(cached, dict) else None)
    if url:
        return url
    for account in _social_accounts_for_user(user):
        extra = account.extra_data or {}
        if not isinstance(extra, dict):
            continue
        url = _normalize_avatar_url(
            extra.get('avatar_url') or extra.get('picture') or extra.get('photo')
        )
        if url:
            return url
    return None


def _social_accounts_for_user(user: User):
    prefetched = getattr(user, '_prefetched_objects_cache', {}).get('socialaccount_set')
    if prefetched is not None:
        return prefetched
    return SocialAccount.objects.filter(user=user)


def _apply_display_name(user: User, user_metadata: dict) -> None:
    """The Django user row is the source of truth for the name, not cached metadata."""
    display_name = user.get_full_name() or user.get_username()
    user_metadata['name'] = display_name
    user_metadata['full_name'] = display_name


def _notify_user_logged_in_for_oauth(request, user: User) -> None:
    """
    OAuth success paths do not call django.contrib.auth.login(), so Django never emits
    user_logged_in and last_login stays stale. Fire the same signal so built-in
    update_last_login runs (and any other user_logged_in receivers).
    """
    user_logged_in.send(sender=user.__class__, request=request, user=user)
    touch_user_last_seen(user)
    from apps.federation.session import remember_provider_session

    remember_provider_session(request, user)


def _last_seen_at_for_user(user: User) -> str | None:
    """ISO 8601 timestamp from UserActivity, or None if never recorded."""
    try:
        ts = user.activity.last_seen_at
    except ObjectDoesNotExist:
        return None
    if ts is None:
        return None
    return ts.isoformat()


def _enrich_user_metadata_avatar(user: User, user_metadata: dict) -> None:
    """
    Fill user_metadata['avatar_url'] from cache, then linked SocialAccount extra_data (GitHub
    avatar_url, etc.). SPA OAuth (SocialLoginView) used to skip caching; this also fixes GET /user.
    """
    explicit = _normalize_avatar_url(user_metadata.get('avatar_url'))
    user_metadata['avatar_url'] = _resolve_avatar_url_for_jwt(user, explicit)


def _preference_payload(preference: UserPreference | None) -> dict:
    if preference is None:
        preference = UserPreference()
    return {
        'themeName': preference.theme_name,
        'language': preference.language,
        'region': preference.region,
        'colorScheme': preference.color_scheme,
    }


def _preference_for_user(user: User) -> UserPreference | None:
    try:
        return user.preference
    except UserPreference.DoesNotExist:
        return None


def _user_preferences_payload(user: User) -> dict:
    return _preference_payload(_preference_for_user(user))


def _preferences_payloads_for_users(user_ids: list[int]) -> dict[int, dict]:
    rows = {
        preference.user_id: preference
        for preference in UserPreference.objects.filter(user_id__in=user_ids)
    }
    return {user_id: _preference_payload(rows.get(user_id)) for user_id in user_ids}


def _user_group_names(user: User, company: Company) -> list[str]:
    return effective_group_display_names_for_user(user, company)


def _admin_user_group_rows(user: User, company: Company) -> list[dict]:
    return _admin_user_group_rows_for_users([user.pk], company).get(user.pk, [])


def _admin_user_group_rows_for_users(
    user_ids: list[int],
    company: Company,
) -> dict[int, list[dict]]:
    ids_by_user = effective_group_ids_for_users(user_ids, company)
    all_group_ids: set[int] = set()
    for group_ids in ids_by_user.values():
        all_group_ids.update(group_ids)
    rows_by_id: dict[int, dict] = {}
    if all_group_ids:
        for row in (
            CompanyGroup.objects.filter(company=company, pk__in=all_group_ids)
            .values('id', 'display_name')
            .order_by('display_name')
        ):
            rows_by_id[row['id']] = row
    result: dict[int, list[dict]] = {}
    for user_id, group_ids in ids_by_user.items():
        rows = [rows_by_id[group_id] for group_id in group_ids if group_id in rows_by_id]
        rows.sort(key=lambda row: row['display_name'])
        result[user_id] = rows
    return result


def _user_display_initials(user: User, full_name: str = '') -> str:
    name = (full_name or user.get_full_name() or user.email or user.get_username() or '?').strip()
    parts = [p for p in name.split() if p]
    if len(parts) >= 2:
        return f'{parts[0][0]}{parts[-1][0]}'.upper()
    return name[:2].upper() if name else '?'
