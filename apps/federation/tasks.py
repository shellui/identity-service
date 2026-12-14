"""Celery tasks: back-channel logout after staff revocation and after POST /api/v1/logout."""

from __future__ import annotations

from types import SimpleNamespace

from celery import shared_task
from django.contrib.auth import get_user_model

from apps.federation.backchannel import (
    send_backchannel_logout,
    send_staff_revoked_logout,
    staff_admin_clients,
)

# Backoff after a connection error or a timeout: 1s, then 2s, then 4s.
LOGOUT_RETRY_DELAYS = (1, 2, 4)


@shared_task(ignore_result=True, name='federation.send_staff_revoked_logout')
def send_staff_revoked_logout_task(user_id: int, client_ids: list | None = None) -> None:
    """POST staff-revoked logout tokens. Transient network errors retry with backoff.

    ``client_ids`` is the staff-admin client list captured when the send was scheduled.
    The worker reads ``OIDC_CLIENTS`` again and keeps those ids, so client secrets stay
    off the broker.
    """
    wanted = {str(item) for item in (client_ids or []) if item}
    clients = [client for client in staff_admin_clients() if str(client.get('client_id') or '') in wanted]
    if not clients:
        return
    user = get_user_model().objects.filter(pk=user_id).first()
    if user is None:
        user = SimpleNamespace(pk=user_id)
    send_staff_revoked_logout(user=user, clients=clients, retry_delays=LOGOUT_RETRY_DELAYS)


@shared_task(ignore_result=True, name='federation.send_backchannel_logout')
def send_backchannel_logout_task(
    user_id: int,
    sid: str | None = None,
    retry_delays: tuple[float, ...] | None = None,
) -> None:
    """POST logout tokens after ``POST /api/v1/logout``.

    Transient network errors use the same backoff as staff revocation. Pass an empty
    ``retry_delays`` when this runs inside the logout request. Client secrets stay in
    ``OIDC_CLIENTS`` and are not put on the broker. ``sid`` is the provider session id
    captured before the request returned.
    """
    user = get_user_model().objects.filter(pk=user_id).first()
    if user is None:
        return
    delays = LOGOUT_RETRY_DELAYS if retry_delays is None else tuple(retry_delays)
    send_backchannel_logout(
        user=user,
        sid=sid or None,
        retry_delays=delays,
        capture_sid=False,
    )
