"""Schedule a service-admin logout when staff access or the account is turned off.

``QuerySet.update()`` and raw SQL skip these signals. Change ``is_staff``,
``is_superuser``, or ``is_active`` with ``User.save()``, or enqueue
``federation.send_staff_revoked_logout``, so the logout is sent.
"""

from __future__ import annotations

import logging

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.db.models.signals import post_save, pre_delete, pre_save
from django.dispatch import receiver
from django.utils import timezone

logger = logging.getLogger(__name__)

User = get_user_model()


def _admin_staff(is_staff: bool, is_superuser: bool) -> bool:
    """Same staff check the service admin sign-in uses."""
    return bool(is_staff or is_superuser)


def _has_live_session(user_id: int) -> bool:
    """True when this user still has a refresh session or a provider browser session."""
    from apps.authapi.models import RefreshTokenSession
    from apps.federation.session import session_ids

    if session_ids(user_id):
        return True
    return RefreshTokenSession.objects.filter(
        user_id=user_id,
        revoked_at__isnull=True,
        expires_at__gt=timezone.now(),
    ).exists()


def note_live_sessions_for_logout(user) -> None:
    """Remember a live session before account deletion revokes it.

    ``delete_user_account`` revokes refresh sessions before ``user.delete()``.
    The delete signal would otherwise see no session and skip the logout.
    """
    if getattr(user, 'pk', None) and _has_live_session(user.pk):
        user._shellui_had_live_sessions = True


def _sync_logout_owed(instance, decision) -> None:
    """Remember a revoke until a later save in this transaction restores access."""
    staff_removed, deactivated = getattr(instance, '_shellui_logout_owed_parts', (False, False))
    if decision:
        staff_removed = staff_removed or bool(decision[0])
        deactivated = deactivated or bool(decision[1])
    if _admin_staff(instance.is_staff, instance.is_superuser):
        staff_removed = False
    if instance.is_active:
        deactivated = False
    instance._shellui_logout_owed_parts = (staff_removed, deactivated)
    instance._shellui_logout_owed = staff_removed or deactivated


def _staff_client_ids() -> list[str]:
    from apps.federation.backchannel import staff_admin_clients

    return [str(client['client_id']) for client in staff_admin_clients() if client.get('client_id')]


def _run_logout_task(user_id: int, client_ids: list[str]) -> None:
    """Enqueue the logout. With no broker, or if the broker rejects it, run the task here."""
    from apps.federation.tasks import send_staff_revoked_logout_task

    if (getattr(settings, 'CELERY_BROKER_URL', '') or '').strip():
        try:
            send_staff_revoked_logout_task.delay(user_id, client_ids)
            return
        except Exception:
            logger.exception('staff revoked logout enqueue failed user_id=%s', user_id)
    send_staff_revoked_logout_task(user_id, client_ids)


def _schedule_logout(user_id: int, client_ids: list[str]) -> None:
    if not client_ids:
        return

    def _send(user_id=user_id, client_ids=client_ids):
        try:
            _run_logout_task(user_id, client_ids)
        except Exception:
            logger.exception('staff revoked backchannel logout failed user_id=%s', user_id)

    transaction.on_commit(_send)


@receiver(pre_save, sender=User, dispatch_uid='federation_staff_revoke_pre_save')
def remember_staff_revoke(sender, instance, raw=False, update_fields=None, **kwargs):
    """Record a true-to-false change of staff access or ``is_active`` before the write."""
    instance._shellui_staff_revoke = None
    if raw or not instance.pk:
        return
    previous = User.objects.filter(pk=instance.pk).only('is_staff', 'is_superuser', 'is_active').first()
    if previous is None:
        return
    written = None if update_fields is None else {str(name) for name in update_fields}

    def next_value(name: str):
        if written is None or name in written:
            return getattr(instance, name)
        return getattr(previous, name)

    staff_removed = _admin_staff(previous.is_staff, previous.is_superuser) and not _admin_staff(
        next_value('is_staff'),
        next_value('is_superuser'),
    )
    deactivated = bool(previous.is_active) and not bool(next_value('is_active'))
    if staff_removed or deactivated:
        instance._shellui_staff_revoke = (staff_removed, deactivated)


@receiver(post_save, sender=User, dispatch_uid='federation_staff_revoke_post_save')
def schedule_staff_revoked_logout(sender, instance, raw=False, created=False, **kwargs):
    """Send after commit, from Django admin and from any other save of the account flags."""
    decision = getattr(instance, '_shellui_staff_revoke', None)
    instance._shellui_staff_revoke = None
    # Kept until the send runs, so a delete in this same transaction still notifies.
    if not raw and not created and instance.pk:
        _sync_logout_owed(instance, decision)
    if raw or created or not decision:
        return
    staff_removed, deactivated = decision
    user_id = instance.pk

    def _send(staff_removed=staff_removed, deactivated=deactivated, user_id=user_id, instance=instance):
        try:
            current = User.objects.filter(pk=user_id).first()
            if current is None:
                # The delete signal sends. The row is already gone.
                return
            still_removed = staff_removed and not _admin_staff(current.is_staff, current.is_superuser)
            still_off = deactivated and not current.is_active
            if not still_removed and not still_off:
                instance._shellui_logout_owed = False
                instance._shellui_logout_owed_parts = (False, False)
                return
            instance._shellui_logout_owed = False
            instance._shellui_logout_owed_parts = (False, False)
            _run_logout_task(user_id, _staff_client_ids())
        except Exception:
            logger.exception('staff revoked backchannel logout failed user_id=%s', user_id)

    transaction.on_commit(_send)


@receiver(pre_delete, sender=User, dispatch_uid='federation_staff_revoke_pre_delete')
def schedule_staff_revoked_logout_on_delete(sender, instance, **kwargs):
    """Covers every delete path, Django admin included, not only ``delete_user_account``.

    The user id is stored before the row goes. The callback does not load User again.
    A delete sends when the account has staff access, had that access cleared in this
    same flow, or has a live session. The in-memory flags can already be false.
    """
    if not getattr(instance, 'pk', None):
        return
    user_id = instance.pk
    stored = User.objects.filter(pk=user_id).only('is_staff', 'is_superuser').first()
    had_staff = stored is not None and _admin_staff(stored.is_staff, stored.is_superuser)
    if not (
        _admin_staff(instance.is_staff, instance.is_superuser)
        or had_staff
        or getattr(instance, '_shellui_logout_owed', False)
        or getattr(instance, '_shellui_had_live_sessions', False)
        or _has_live_session(user_id)
    ):
        return
    _schedule_logout(user_id, _staff_client_ids())
