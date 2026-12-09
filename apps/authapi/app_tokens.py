"""Supabase-ready claims and per-app tokens. See docs/supabase.md."""

from __future__ import annotations

import re

from django.conf import settings

from .tokens import APP_AUDIENCE_PREFIX

ROLE_AUTHENTICATED = 'authenticated'
# Values JWT_ROLE_CLAIM may take. Anything else (service_role, anon, postgres…) refuses to start.
ALLOWED_ROLE_CLAIMS = frozenset({ROLE_AUTHENTICATED, ''})

KIND_SESSION = 'session'
KIND_PAT = 'pat'
KIND_APP = 'app'

APP_ID_MAX_LENGTH = 80
# The marketplace catalog slug format: lowercase, hyphens, at most one slash.
_APP_ID_RE = re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*(?:/[a-z0-9]+(?:-[a-z0-9]+)*)?$')


def is_valid_app_id(value) -> bool:
    return isinstance(value, str) and len(value) <= APP_ID_MAX_LENGTH and bool(_APP_ID_RE.fullmatch(value))


def app_audience(app_id: str) -> str:
    if not is_valid_app_id(app_id):
        raise ValueError('Invalid app id.')
    return f'{APP_AUDIENCE_PREFIX}{app_id}'


def _role_for(kind: str) -> str:
    role = getattr(settings, 'JWT_ROLE_CLAIM', ROLE_AUTHENTICATED)
    if role not in ALLOWED_ROLE_CLAIMS:
        raise ValueError('JWT_ROLE_CLAIM must be "authenticated" or empty.')
    if kind == KIND_SESSION and getattr(settings, 'JWT_ROLE_ON_SESSION_TOKENS_DISABLED', False):
        return ''
    return role


def apply_supabase_claims(access, user, kind: str) -> None:
    """Set ``sub`` and, by token kind, ``role`` on a user access token.

    Never call it on a refresh token: simplejwt copies refresh claims into new access tokens.
    """
    if kind not in {KIND_SESSION, KIND_PAT, KIND_APP}:
        raise ValueError(f'Unknown token kind {kind!r}.')
    if access.get('token_type') not in {'access', 'app_access'}:
        raise ValueError('Supabase claims go on access tokens only.')
    access['sub'] = str(user.pk)
    role = _role_for(kind)
    if role:
        access['role'] = role
    elif 'role' in access.payload:
        del access['role']
