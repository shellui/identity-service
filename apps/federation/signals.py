"""Schedule a service-admin logout when staff access or the account is turned off."""

from __future__ import annotations

import logging

from types import SimpleNamespace

from django.contrib.auth import get_user_model
from django.db import transaction
from django.db.models.signals import post_save, pre_delete, pre_save
from django.dispatch import receiver

logger = logging.getLogger(__name__)

User = get_user_model()


def _admin_staff(is_staff: bool, is_superuser: bool) -> bool:
    """Same staff check the service admin sign-in uses."""
    return bool(is_staff or is_superuser)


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
    if raw or created or not decision:
        return
    staff_removed, deactivated = decision
    user_id = instance.pk

    def _send(staff_removed=staff_removed, deactivated=deactivated, user_id=user_id):
        try:
            current = User.objects.filter(pk=user_id).first()
            if current is None:
                return
            still_removed = staff_removed and not _admin_staff(current.is_staff, current.is_superuser)
            still_off = deactivated and not current.is_active
            if not still_removed and not still_off:
                return
            from apps.federation.backchannel import send_staff_revoked_logout

            send_staff_revoked_logout(user=current)
        except Exception:
            logger.exception('staff revoked backchannel logout failed user_id=%s', user_id)

    transaction.on_commit(_send)


@receiver(pre_delete, sender=User, dispatch_uid='federation_staff_revoke_pre_delete')
def schedule_staff_revoked_logout_on_delete(sender, instance, **kwargs):
    """Covers every delete path, Django admin included, not only ``delete_user_account``.

    The user id is stored before the row goes. The callback does not load User again.
    """
    if not getattr(instance, 'pk', None):
        return
    if not instance.is_active or not _admin_staff(instance.is_staff, instance.is_superuser):
        return
    from apps.federation.backchannel import staff_admin_clients

    clients = list(staff_admin_clients())
    if not clients:
        return
    user_id = instance.pk

    def _send(user_id=user_id, clients=clients):
        try:
            from apps.federation.backchannel import send_staff_revoked_logout

            send_staff_revoked_logout(user=SimpleNamespace(pk=user_id), clients=clients)
        except Exception:
            logger.exception('staff revoked backchannel logout failed user_id=%s', user_id)

    transaction.on_commit(_send)
