"""SQLite and PostgreSQL database configuration."""

import os

import dj_database_url

from config.settings.core import DEBUG
from config.settings.env import (
    BASE_DIR,
    _env_bool,
    _env_int,
    _env_non_negative_float,
    _env_str,
    _running_management_command,
)

# Database
# https://docs.djangoproject.com/en/6.0/ref/settings/#databases

POSTGRES_DATABASE_URL = os.getenv('POSTGRES_DATABASE_URL', '').strip()


def _postgres_timeout_options(statement_timeout: float, lock_timeout: float) -> str:
    """
    Build the libpq ``options`` string that sets server-side query deadlines.

    Values are in seconds. 0 turns a deadline off. Postgres expects milliseconds.
    """
    parts = []
    if statement_timeout > 0:
        parts.append(f'-c statement_timeout={int(statement_timeout * 1000)}')
    if lock_timeout > 0:
        parts.append(f'-c lock_timeout={int(lock_timeout * 1000)}')
    return ' '.join(parts)


if POSTGRES_DATABASE_URL:
    _postgres_ssl_require = _env_bool('POSTGRES_SSL_REQUIRE', not DEBUG)
    _postgres_connect_timeout = _env_int('POSTGRES_CONNECT_TIMEOUT', 10)
    # Server-side deadlines in seconds (0 turns one off). Not applied to `migrate`, so a
    # long migration at boot is not cut short.
    POSTGRES_STATEMENT_TIMEOUT = _env_non_negative_float('POSTGRES_STATEMENT_TIMEOUT', 15.0)
    POSTGRES_LOCK_TIMEOUT = _env_non_negative_float('POSTGRES_LOCK_TIMEOUT', 5.0)
    DATABASES = {
        'default': dj_database_url.parse(
            POSTGRES_DATABASE_URL,
            conn_max_age=600,
            ssl_require=_postgres_ssl_require,
        )
    }
    DATABASES['default']['CONN_HEALTH_CHECKS'] = True
    DATABASES['default'].setdefault('OPTIONS', {})
    DATABASES['default']['OPTIONS']['connect_timeout'] = _postgres_connect_timeout
    if not _running_management_command('migrate'):
        _postgres_timeouts = _postgres_timeout_options(
            POSTGRES_STATEMENT_TIMEOUT,
            POSTGRES_LOCK_TIMEOUT,
        )
        if _postgres_timeouts:
            _existing_options = DATABASES['default']['OPTIONS'].get('options', '').strip()
            DATABASES['default']['OPTIONS']['options'] = ' '.join(
                part for part in (_existing_options, _postgres_timeouts) if part
            )
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': _env_str('SQLITE_PATH', str(BASE_DIR / 'db.sqlite3')),
            # Wait for the lock instead of failing immediately under concurrent writes
            # (e.g. token refresh updating UserActivity.last_seen_at).
            'OPTIONS': {
                'timeout': 20,
            },
        }
    }
