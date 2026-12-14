"""Back-channel logout. The provider sends; the relying party revokes local sessions."""

from __future__ import annotations

import logging
import time
from urllib.parse import urlsplit, urlunsplit

import requests
from django.conf import settings
from django.core.cache import cache
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from apps.federation.http import FederationView

from apps.authapi.refresh_sessions import revoke_all_refresh_sessions_for_user
from apps.federation.events import emit_backchannel_logout_sent
from apps.federation.models import UpstreamAccount
from apps.federation.provider import client_is_staff_admin
from apps.federation.role import is_global, is_region
from apps.federation.session import clear_session_ids, session_ids
from apps.federation.signing import TokenError, issuer, new_jti, sign_rs256, unix_now, verify_pinned

logger = logging.getLogger(__name__)

LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
STAFF_REVOKED_REASON = 'staff_revoked'


def send_backchannel_logout(
    *,
    user,
    sid: str | None = None,
    retry_delays: tuple[float, ...] = (),
    capture_sid: bool = True,
) -> None:
    """Tell each configured client to end sessions for this user. No-op unless provider role.

    ``capture_sid`` reads the latest provider session id and clears that list. ``POST /api/v1/logout``
    captures the id itself and the Celery task calls this with ``capture_sid`` false.
    """
    if not is_global() or user is None:
        return
    if capture_sid:
        stored = session_ids(user.pk)
        if stored:
            sid = stored[-1]
        clear_session_ids(user.pk)
    _post_logout_tokens(
        user,
        clients=getattr(settings, 'OIDC_CLIENTS', []) or [],
        sid=sid,
        retry_delays=retry_delays,
    )


def schedule_backchannel_logout(*, user) -> None:
    """Enqueue back-channel logout. With no broker, or if enqueue fails, send in this process."""
    if not is_global() or user is None or not getattr(user, 'pk', None):
        return
    stored = session_ids(user.pk)
    sid = stored[-1] if stored else None
    from apps.federation.tasks import send_backchannel_logout_task

    # Queue first, then drop the provider session id. A restart after the clear and
    # before the enqueue would lose the delivery.
    if (getattr(settings, 'CELERY_BROKER_URL', '') or '').strip():
        try:
            send_backchannel_logout_task.delay(user.pk, sid)
            clear_session_ids(user.pk)
            return
        except Exception:
            logger.exception('backchannel logout enqueue failed user_id=%s', user.pk)
    # No backoff here. The request is already the fallback, and a down broker must not
    # add the 1s, 2s, 4s sleeps on top of each timeout.
    send_backchannel_logout_task(user.pk, sid, ())
    clear_session_ids(user.pk)


def staff_admin_clients() -> list:
    return [client for client in (getattr(settings, 'OIDC_CLIENTS', []) or []) if client_is_staff_admin(client)]


def send_staff_revoked_logout(*, user, clients=None, retry_delays: tuple[float, ...] = ()) -> None:
    """Tell each service admin client that staff access or the account is off.

    Runs in every instance role. A failed POST is logged and does not raise.
    ``iss`` matches the admin ``id_token`` (``JWT_ISSUER`` with no trailing slash).
    ``clients`` is the list captured at delete time. Omit it to read ``OIDC_CLIENTS`` now.
    ``retry_delays`` is the backoff, in seconds, after each transient network error.
    """
    if user is None or not getattr(user, 'pk', None):
        return
    if clients is None:
        clients = staff_admin_clients()
    if not clients:
        return
    iss = issuer()
    if not iss:
        logger.warning('staff revoked backchannel skipped: JWT_ISSUER is empty')
        return
    _post_logout_tokens(
        user,
        clients=clients,
        sid=None,
        reason=STAFF_REVOKED_REASON,
        iss=iss,
        log_errors=True,
        retry_delays=retry_delays,
    )


def _post_logout_tokens(
    user,
    *,
    clients,
    sid,
    reason: str | None = None,
    iss: str | None = None,
    log_errors: bool = False,
    retry_delays: tuple[float, ...] = (),
) -> None:
    timeout = float(getattr(settings, 'OIDC_BACKCHANNEL_TIMEOUT_SECONDS', 3))
    for client in clients:
        uri = (client.get('backchannel_logout_uri') or '').strip()
        if not uri:
            if log_errors:
                logger.warning(
                    'staff revoked backchannel skipped: empty backchannel_logout_uri client_id=%s',
                    client.get('client_id'),
                )
            continue
        client_id = client['client_id']
        try:
            token = _logout_token(user, client_id=client_id, sid=sid, reason=reason, iss=iss)
        except Exception:
            if not log_errors:
                raise
            logger.warning('backchannel logout failed client_id=%s', client_id, exc_info=True)
            continue
        if not _post_logout_token(
            uri,
            token,
            timeout=timeout,
            client_id=client_id,
            log_errors=log_errors,
            retry_delays=retry_delays,
        ):
            continue
        try:
            emit_backchannel_logout_sent(user=user, client_id=client_id)
        except Exception:
            if not log_errors:
                raise
            logger.warning('backchannel logout failed client_id=%s', client_id, exc_info=True)


def logout_post_url(uri: str) -> str:
    """Rewrite a mapped public origin to its internal base. Path and query stay.

    The pair comes from ``GLOBAL_REGION_INTERNAL_URLS`` (operator configuration). An origin
    that is not in the map is returned unchanged. Configured client URIs are not rewritten
    at parse time, so they stay https unless ``DEBUG`` is on.
    """
    parts = urlsplit((uri or '').strip())
    if parts.scheme not in {'http', 'https'} or not parts.netloc:
        return uri
    origin = f'{parts.scheme}://{parts.netloc}'.lower()
    for public, internal in getattr(settings, 'GLOBAL_REGION_INTERNAL_URLS', ()) or ():
        if origin == public.lower():
            target = urlsplit(internal)
            return urlunsplit(
                (target.scheme, target.netloc, parts.path, parts.query, parts.fragment)
            )
    return uri


def _post_logout_token(
    uri: str,
    token: str,
    *,
    timeout: float,
    client_id: str,
    log_errors: bool,
    retry_delays: tuple[float, ...],
) -> bool:
    """POST one logout token. Network errors use ``retry_delays`` (seconds) before giving up."""
    uri = logout_post_url(uri)
    delays = tuple(retry_delays)
    for attempt in range(len(delays) + 1):
        try:
            response = requests.post(
                uri,
                data={'logout_token': token},
                timeout=timeout,
                allow_redirects=False,
                headers={'Content-Type': 'application/x-www-form-urlencoded'},
            )
            status_code = getattr(response, 'status_code', None)
            if isinstance(status_code, int) and not 200 <= status_code < 300:
                logger.warning('backchannel logout failed client_id=%s status=%s', client_id, status_code)
                return False
            return True
        except (requests.ConnectionError, requests.Timeout):
            if attempt >= len(delays):
                logger.warning('backchannel logout failed client_id=%s', client_id)
                return False
            time.sleep(delays[attempt])
        except requests.RequestException:
            logger.warning('backchannel logout failed client_id=%s', client_id)
            return False
        except Exception:
            if not log_errors:
                raise
            logger.warning('backchannel logout failed client_id=%s', client_id, exc_info=True)
            return False
    return False


class BackchannelLogoutView(FederationView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        if not is_region():
            return Response(status=404)
        raw = request.data.get('logout_token') if isinstance(request.data, dict) else None
        if not isinstance(raw, str) or not raw.strip():
            raw = request.POST.get('logout_token')
        if not isinstance(raw, str) or not raw.strip():
            return Response({'error': 'invalid_request'}, status=400)
        try:
            claims = verify_pinned(
                raw.strip(),
                audience=settings.GLOBAL_CLIENT_ID,
                issuer_url=settings.GLOBAL_ISSUER_URL,
                require=['exp', 'iat', 'iss', 'aud', 'jti'],
            )
        except TokenError:
            return Response({'error': 'invalid_token'}, status=400)
        events = claims.get('events')
        if not isinstance(events, dict) or LOGOUT_EVENT not in events:
            return Response({'error': 'invalid_token'}, status=400)
        if claims.get('nonce') is not None:
            return Response({'error': 'invalid_token'}, status=400)
        sub = str(claims.get('sub') or '').strip()
        if not sub:
            return Response({'error': 'invalid_token'}, status=400)
        jti = str(claims['jti'])
        ttl = max(1, int(claims['exp']) - unix_now())
        if not cache.add(f'federation:logout-jti:{jti}', 1, timeout=ttl):
            return Response({'error': 'invalid_token'}, status=400)
        issuer = str(claims.get('iss') or '').rstrip('/')
        link = UpstreamAccount.objects.filter(issuer=issuer, sub=sub).select_related('user').first()
        if link is not None:
            revoke_all_refresh_sessions_for_user(link.user)
        return Response(status=200)


def _logout_token(user, *, client_id: str, sid: str | None, reason: str | None = None, iss: str | None = None) -> str:
    now = unix_now()
    event: dict = {}
    if reason:
        event['reason'] = reason
    claims = {
        'iss': (settings.JWT_ISSUER or '').rstrip('/') if iss is None else iss,
        'sub': str(user.pk),
        'aud': str(client_id),
        'iat': now,
        'exp': now + 60,
        'jti': new_jti(),
        'events': {LOGOUT_EVENT: event},
    }
    if sid:
        claims['sid'] = sid
    return sign_rs256(claims)
