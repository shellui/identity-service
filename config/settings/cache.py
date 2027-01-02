"""Shared cache for rate limits, token denylist, and OAuth state."""

import os

REDIS_URL = os.getenv('REDIS_URL', '').strip()


def _caches_config(redis_url: str) -> dict:
    """
    Shared cache for auth rate limits, access-token denylist, and activity throttles.

    When ``REDIS_URL`` is set, use Django's Redis backend (requires the ``redis`` package).
    Otherwise use in-process LocMem (DEBUG=true only: not shared across Gunicorn workers).
    """
    if redis_url:
        return {
            'default': {
                'BACKEND': 'django.core.cache.backends.redis.RedisCache',
                'LOCATION': redis_url,
            }
        }
    return {
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
            'LOCATION': 'identity-service-auth',
        }
    }


# Cache-backed auth rate limits (see apps/authapi/throttling.py), logout denylist, OAuth
# PKCE state and SAML replay protection. Required when DEBUG=false: the deploy check
# authapi.E004 and the Docker entrypoint refuse to start without it.
CACHES = _caches_config(REDIS_URL)
