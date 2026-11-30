"""tools/healthcheck.py worker-mode marker, env override, and PID 1 fallback."""

import importlib.util
import io
import os
import tempfile
import unittest.mock
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase


def _load_healthcheck(name='tools_healthcheck'):
    path = Path(settings.BASE_DIR) / 'tools' / 'healthcheck.py'
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _fake_proc1_cmdline(payload: bytes):
    """Open /proc/1/cmdline with a fixed argv blob; leave other paths alone."""
    real_open = open

    def fake_open(path, mode='r', *args, **kwargs):
        if str(path) == '/proc/1/cmdline':
            return io.BytesIO(payload)
        return real_open(path, mode, *args, **kwargs)

    return unittest.mock.patch('builtins.open', fake_open)


def _fake_proc1_missing():
    """Raise OSError for /proc/1/cmdline (no proc, or unreadable)."""
    real_open = open

    def fake_open(path, mode='r', *args, **kwargs):
        if str(path) == '/proc/1/cmdline':
            raise FileNotFoundError('/proc/1/cmdline')
        return real_open(path, mode, *args, **kwargs)

    return unittest.mock.patch('builtins.open', fake_open)


GUNICORN_PID1 = b'/usr/local/bin/gunicorn\x00config.wsgi:application\x00'
CELERY_PID1 = b'/usr/local/bin/celery\x00-A\x00config\x00worker\x00'


class HealthcheckWorkerModeTests(SimpleTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.marker = self.tmp / 'identity-worker-mode'
        self._env = unittest.mock.patch.dict(
            os.environ, {'WORKER_MODE_MARKER': str(self.marker)}, clear=False
        )
        self._env.start()
        self.module = _load_healthcheck()

    def tearDown(self):
        self._env.stop()
        if self.marker.exists():
            self.marker.unlink()
        if self.tmp.exists():
            self.tmp.rmdir()

    def test_marker_file_is_worker_mode(self):
        with _fake_proc1_cmdline(GUNICORN_PID1):
            self.assertFalse(self.module._is_worker_mode())
        self.marker.write_text('')
        self.assertTrue(self.module._is_worker_mode())

    def test_main_passes_when_the_marker_is_present(self):
        self.marker.write_text('')
        self.assertEqual(self.module.main(), 0)

    def test_WORKER_MODE_MARKER_env_overrides_the_default_path(self):
        self.assertEqual(self.module.WORKER_MODE_MARKER, str(self.marker))
        self.assertNotEqual(self.module.WORKER_MODE_MARKER, '/tmp/identity-worker-mode')
        with _fake_proc1_cmdline(GUNICORN_PID1):
            self.assertFalse(self.module._is_worker_mode())
        self.marker.write_text('')
        self.assertTrue(self.module._is_worker_mode())

    def test_celery_as_pid_1_is_worker_mode_fallback(self):
        self.assertFalse(self.marker.exists())
        with _fake_proc1_cmdline(CELERY_PID1):
            self.assertTrue(self.module._is_worker_mode())

    def test_non_celery_pid_1_is_not_worker_mode(self):
        self.assertFalse(self.marker.exists())
        with _fake_proc1_cmdline(GUNICORN_PID1):
            self.assertFalse(self.module._is_worker_mode())

    def test_default_marker_path_is_used_when_the_override_is_unset(self):
        env = {k: v for k, v in os.environ.items() if k != 'WORKER_MODE_MARKER'}
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            module = _load_healthcheck('tools_healthcheck_default_path')
            self.assertEqual(module.WORKER_MODE_MARKER, '/tmp/identity-worker-mode')
            default = Path('/tmp/identity-worker-mode')
            existed = default.exists()
            try:
                if not existed:
                    default.write_text('')
                self.assertTrue(module._is_worker_mode())
            finally:
                if not existed and default.exists():
                    default.unlink()

    def test_missing_proc_cmdline_is_not_worker_mode(self):
        self.assertFalse(self.marker.exists())
        with _fake_proc1_missing():
            self.assertFalse(self.module._is_worker_mode())
