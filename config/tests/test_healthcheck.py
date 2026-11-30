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
        self.assertFalse(self.module._is_worker_mode())
        self.marker.write_text('')
        self.assertTrue(self.module._is_worker_mode())

    def test_main_passes_when_the_marker_is_present(self):
        self.marker.write_text('')
        self.assertEqual(self.module.main(), 0)

    def test_WORKER_MODE_MARKER_env_overrides_the_default_path(self):
        self.assertEqual(self.module.WORKER_MODE_MARKER, str(self.marker))
        self.assertNotEqual(self.module.WORKER_MODE_MARKER, '/tmp/identity-worker-mode')
        self.assertFalse(self.module._is_worker_mode())
        self.marker.write_text('')
        self.assertTrue(self.module._is_worker_mode())

    def test_celery_as_pid_1_is_worker_mode_fallback(self):
        real_open = open

        def fake_open(path, mode='r', *args, **kwargs):
            if str(path) == '/proc/1/cmdline':
                return io.BytesIO(b'/usr/local/bin/celery\x00-A\x00config\x00worker\x00')
            return real_open(path, mode, *args, **kwargs)

        self.assertFalse(self.marker.exists())
        with unittest.mock.patch('builtins.open', fake_open):
            self.assertTrue(self.module._is_worker_mode())

    def test_non_celery_pid_1_is_not_worker_mode(self):
        real_open = open

        def fake_open(path, mode='r', *args, **kwargs):
            if str(path) == '/proc/1/cmdline':
                return io.BytesIO(b'/usr/local/bin/gunicorn\x00config.wsgi:application\x00')
            return real_open(path, mode, *args, **kwargs)

        self.assertFalse(self.marker.exists())
        with unittest.mock.patch('builtins.open', fake_open):
            self.assertFalse(self.module._is_worker_mode())
