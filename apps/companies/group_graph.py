"""Nested company group graph: cycle checks and effective user membership."""

from __future__ import annotations

from collections.abc import Iterable

from django.contrib.auth import get_user_model

from .models import Company, CompanyGroup

User = get_user_model()


class NestedGroupCycleError(ValueError):
    """Raised when a nested group link would create a cycle or self-membership."""


def would_create_group_cycle(parent: CompanyGroup, child: CompanyGroup) -> bool:
    """
    Return True if adding ``child`` as a member group of ``parent`` would create a cycle.

    Walk nested members starting from ``child``; if ``parent`` is reachable, the new edge closes a loop.
    """
    if parent.pk is not None and child.pk is not None and parent.pk == child.pk:
        return True
    if parent.pk is None or child.pk is None:
        return parent is child

    company_id = child.company_id
    stack = list(child.member_groups.filter(company_id=company_id))
    seen: set[int] = set()
    while stack:
        nested = stack.pop()
        if nested.pk in seen:
            continue
        seen.add(nested.pk)
        if nested.company_id != company_id:
            continue
        if nested.pk == parent.pk:
            return True
        stack.extend(nested.member_groups.filter(company_id=company_id))
    return False


def assert_nested_group_link_allowed(parent: CompanyGroup, child: CompanyGroup) -> None:
    if parent.company_id != child.company_id:
        raise NestedGroupCycleError('Nested group members must belong to the same company.')
    if would_create_group_cycle(parent, child):
        raise NestedGroupCycleError('Nested group membership would create a cycle or self-reference.')


def effective_user_ids_for_group(group: CompanyGroup) -> set[int]:
    """
    All user ids in ``group`` including users in nested member groups (transitive, cycle-safe).
    """
    company_id = group.company_id
    user_ids: set[int] = set(group.members.values_list('pk', flat=True))
    seen_groups: set[int] = set()
    stack = list(group.member_groups.filter(company_id=company_id))
    while stack:
        nested = stack.pop()
        if nested.pk in seen_groups:
            continue
        if nested.company_id != company_id:
            continue
        seen_groups.add(nested.pk)
        user_ids.update(nested.members.values_list('pk', flat=True))
        stack.extend(nested.member_groups.filter(company_id=company_id))
    return user_ids


def _parent_group_ids_by_child(company_id: int) -> dict[int, list[int]]:
    """Map each nested child group id to its parent group ids in ``company_id``."""
    parents: dict[int, list[int]] = {}
    rows = CompanyGroup.member_groups.through.objects.filter(
        from_companygroup__company_id=company_id,
        to_companygroup__company_id=company_id,
    ).values_list('from_companygroup_id', 'to_companygroup_id')
    for parent_id, child_id in rows:
        parents.setdefault(child_id, []).append(parent_id)
    return parents


def _walk_effective_group_ids(
    direct_ids: Iterable[int],
    parents_by_child: dict[int, list[int]],
) -> set[int]:
    group_ids: set[int] = set()
    seen: set[int] = set()
    stack = list(direct_ids)
    while stack:
        group_id = stack.pop()
        if group_id in seen:
            continue
        seen.add(group_id)
        group_ids.add(group_id)
        stack.extend(parents_by_child.get(group_id, ()))
    return group_ids


def effective_group_ids_for_user(user: User, company: Company) -> set[int]:
    """
    All group ids in ``company`` where ``user`` is an effective member: direct ``members``
    plus any ancestor via ``parent_groups`` (transitive, cycle-safe).
    """
    return effective_group_ids_for_users([user.pk], company).get(user.pk, set())


def effective_group_ids_for_users(
    user_ids: Iterable[int],
    company: Company,
) -> dict[int, set[int]]:
    """
    Effective group ids for many users in ``company``.

    Loads direct memberships and nested parent links once, then walks ancestors in memory.
    """
    ids = [int(user_id) for user_id in user_ids]
    result: dict[int, set[int]] = {user_id: set() for user_id in ids}
    if not ids:
        return result

    company_id = company.pk
    parents_by_child = _parent_group_ids_by_child(company_id)
    direct_by_user: dict[int, list[int]] = {user_id: [] for user_id in ids}
    member_rows = CompanyGroup.members.through.objects.filter(
        companygroup__company_id=company_id,
        user_id__in=ids,
    ).values_list('user_id', 'companygroup_id')
    for user_id, group_id in member_rows:
        direct_by_user[user_id].append(group_id)

    for user_id, direct_ids in direct_by_user.items():
        result[user_id] = _walk_effective_group_ids(direct_ids, parents_by_child)
    return result


def effective_group_display_names_for_user(user: User, company: Company) -> list[str]:
    """Sorted unique ``display_name`` values for groups returned by ``effective_group_ids_for_user``."""
    group_ids = effective_group_ids_for_user(user, company)
    if not group_ids:
        return []
    return list(
        CompanyGroup.objects.filter(company=company, pk__in=group_ids)
        .values_list('display_name', flat=True)
        .order_by('display_name')
    )
