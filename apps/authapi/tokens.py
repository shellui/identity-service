"""Shellui JWT token classes with optional ``kid`` header for RS256."""

from __future__ import annotations

from typing import Any

import jwt
from django.conf import settings
from rest_framework_simplejwt.backends import TokenBackend
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.tokens import AccessToken as BaseAccessToken
from rest_framework_simplejwt.tokens import RefreshToken as BaseRefreshToken


class ShellUITokenBackend(TokenBackend):
    """Adds ``kid`` to JWT headers when an active key id is configured."""

    def encode(self, payload: dict[str, Any]) -> str:
        jwt_payload = payload.copy()
        if self.audience is not None:
            jwt_payload['aud'] = self.audience
        if self.issuer is not None:
            jwt_payload['iss'] = self.issuer

        headers: dict[str, str] = {}
        kid = getattr(settings, 'JWT_ACTIVE_KEY_ID', '')
        if kid:
            headers['kid'] = kid

        token = jwt.encode(
            jwt_payload,
            self.prepared_signing_key,
            algorithm=self.algorithm,
            headers=headers or None,
            json_encoder=self.json_encoder,
        )
        if isinstance(token, bytes):
            return token.decode('utf-8')
        return token


def _shellui_token_backend() -> ShellUITokenBackend:
    return ShellUITokenBackend(
        api_settings.ALGORITHM,
        api_settings.SIGNING_KEY,
        api_settings.VERIFYING_KEY,
        api_settings.AUDIENCE,
        api_settings.ISSUER,
        api_settings.JWK_URL,
        api_settings.LEEWAY,
        api_settings.JSON_ENCODER,
    )


class ShellUIAccessToken(BaseAccessToken):
    @classmethod
    def get_token_backend(cls):
        return _shellui_token_backend()


APP_AUDIENCE_PREFIX = 'app:'


class ShellUIAppAccessToken(ShellUIAccessToken):
    """Token for one app (``aud`` is ``app:<id>``, a string). No Shellui service accepts it.

    The backend forces ``aud`` to ``JWT_AUDIENCE`` on encode, so this class encodes with the
    app audience from its own payload and refuses anything else.
    """

    token_type = 'app_access'

    def __str__(self) -> str:
        audience = self.payload.get('aud')
        if not isinstance(audience, str) or not audience.startswith(APP_AUDIENCE_PREFIX):
            raise ValueError('An app token needs aud "app:<app id>".')
        backend = _shellui_token_backend()
        backend.audience = audience
        return backend.encode(self.payload)


class ShellUIRefreshToken(BaseRefreshToken):
    access_token_class = ShellUIAccessToken
    # simplejwt copies every refresh claim into the access token it builds. ``role`` must never
    # ride along, so JWT_ROLE_ON_SESSION_TOKENS_DISABLED keeps working (docs/supabase.md).
    no_copy_claims = (*BaseRefreshToken.no_copy_claims, 'role')

    @classmethod
    def get_token_backend(cls):
        return _shellui_token_backend()
