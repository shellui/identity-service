"""Celery worker, beat schedule, and scheduler lock settings."""

import os
from datetime import timedelta

from config.settings.cache import REDIS_URL
from config.settings.env import _env_bool


def _celery_broker_url(redis_url: str, override: str) -> str:
    """Broker for the scheduled jobs: ``CELERY_BROKER_URL`` when set, else ``REDIS_URL``."""
    return (override or '').strip() or (redis_url or '').strip()


def scheduled_jobs_beat_schedule() -> dict:
    """
    Celery beat entries for the scheduled jobs.

    ``expires`` drops a message that waited longer than its period (worker down or
    busy), so a backlog never turns into a burst of runs.
    """
    from celery.schedules import crontab

    return {
        'retry-webhooks': {
            'task': 'actions.retry_webhooks',
            'schedule': timedelta(seconds=60),
            'options': {'expires': 55},
        },
        'purge-deleted-companies': {
            'task': 'companies.purge_deleted_companies',
            'schedule': timedelta(seconds=60),
            'options': {'expires': 55},
        },
        'purge-expired-data': {
            'task': 'actions.purge_expired_data',
            # Hourly at minute 17: off the top of the hour, where many jobs start.
            'schedule': crontab(minute=17),
            'options': {'expires': 3000},
        },
    }


# Scheduled jobs (Celery worker + beat, started by the Docker entrypoint).
# See docs/scheduled-jobs.md. The broker is REDIS_URL unless CELERY_BROKER_URL is set.
# SCHEDULER_ENABLED is read by the entrypoint; it is here so tests and checks see it.
SCHEDULER_ENABLED = _env_bool('SCHEDULER_ENABLED', True)
CELERY_BROKER_URL = _celery_broker_url(REDIS_URL, os.getenv('CELERY_BROKER_URL', ''))
# Own queue and lock prefix, so services sharing one Redis never take each other's tasks.
CELERY_TASK_DEFAULT_QUEUE = 'identity-service'
SCHEDULER_LOCK_PREFIX = 'identity-service:scheduler'
CELERY_TIMEZONE = 'UTC'
CELERY_ENABLE_UTC = True
CELERY_TASK_IGNORE_RESULT = True
CELERY_RESULT_EXPIRES = None
CELERY_RESULT_BACKEND = None
CELERY_TASK_SERIALIZER = 'json'
CELERY_ACCEPT_CONTENT = ['json']
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_WORKER_HIJACK_ROOT_LOGGER = False
CELERY_WORKER_REDIRECT_STDOUTS = False
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
CELERY_BEAT_SCHEDULE = scheduled_jobs_beat_schedule()
# In-memory scheduler. PersistentScheduler writes a shelve/dbm file, and on
# Python 3.13 and later the default dbm is sqlite, which can crash Beat with
# "locking protocol". Last-run times are not kept; the schedule is CELERY_BEAT_SCHEDULE.
CELERY_BEAT_SCHEDULER = 'celery.beat.Scheduler'
