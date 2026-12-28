"""Log level, slow-request threshold, Sentry, and logging configuration."""

import os

from django.core.exceptions import ImproperlyConfigured

from config.settings.core import DEBUG
from config.settings.env import VERSION, _env_float, _env_non_negative_float

# Logging: always write to stdout (Docker / Coolify logs), also when DEBUG=false.
LOG_LEVEL = os.getenv('LOG_LEVEL', '').strip().upper() or ('DEBUG' if DEBUG else 'INFO')
if LOG_LEVEL not in {'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'}:
    raise ImproperlyConfigured(
        f'LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR or CRITICAL. Got: {LOG_LEVEL!r}'
    )
# Requests slower than this many seconds are logged as a warning. 0 turns it off.
SLOW_REQUEST_THRESHOLD_SECONDS = _env_non_negative_float('SLOW_REQUEST_THRESHOLD_SECONDS', 2.0)

# Sentry error reporting (optional, turned on only when SENTRY_DSN is set)
SENTRY_DSN = os.getenv('SENTRY_DSN', '').strip()
SENTRY_ENVIRONMENT = os.getenv('SENTRY_ENVIRONMENT', '').strip() or (
    'development' if DEBUG else 'production'
)
SENTRY_RELEASE = os.getenv('SENTRY_RELEASE', '').strip() or VERSION
SENTRY_TRACES_SAMPLE_RATE = _env_float('SENTRY_TRACES_SAMPLE_RATE', 0.0)

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'filters': {
        'request_id': {
            '()': 'config.request_context.RequestIdFilter',
        },
    },
    'formatters': {
        'console': {
            '()': 'shellui_django.telemetry.TraceContextFormatter',
            'format': '{asctime} {levelname} [{name}] [req={request_id}] trace_id={trace_id} span_id={span_id} {message}',
            'style': '{',
            'datefmt': '%Y-%m-%d %H:%M:%S',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'stream': 'ext://sys.stdout',
            'formatter': 'console',
            'filters': ['request_id'],
        },
    },
    'root': {
        'handlers': ['console'],
        'level': LOG_LEVEL,
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        # 5xx as ERROR and 4xx as WARNING, including when DEBUG=false.
        'django.request': {
            'handlers': ['console'],
            'level': 'WARNING',
            'propagate': False,
        },
        # DisallowedHost, CSRF failures and other security warnings.
        'django.security': {
            'handlers': ['console'],
            'level': 'WARNING',
            'propagate': False,
        },
        'django.server': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'apps': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
        },
        'config': {
            'handlers': ['console'],
            'level': LOG_LEVEL,
            'propagate': False,
        },
        # Celery's own DEBUG output is internals only, so it stops at INFO.
        'celery': {
            'handlers': ['console'],
            'level': 'INFO' if LOG_LEVEL == 'DEBUG' else LOG_LEVEL,
            'propagate': False,
        },
        # "Task received" and "Task succeeded" lines every minute are noise. Failures
        # are still logged as errors. LOG_LEVEL=DEBUG shows them.
        'celery.app.trace': {
            'handlers': ['console'],
            'level': 'INFO' if LOG_LEVEL == 'DEBUG' else 'WARNING',
            'propagate': False,
        },
        'celery.worker.strategy': {
            'handlers': ['console'],
            'level': 'INFO' if LOG_LEVEL == 'DEBUG' else 'WARNING',
            'propagate': False,
        },
    },
}
