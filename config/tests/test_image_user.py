"""The production image stays root at start so it can chown an existing volume."""

from __future__ import annotations

import re
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase


class ImageUserTests(SimpleTestCase):
    def test_root_entrypoint_chown_is_the_documented_trivy_exception(self):
        root = Path(settings.BASE_DIR)
        dockerfile = (root / 'Dockerfile').read_text()
        production = re.split(r'(?m)^FROM ', dockerfile)[-1]
        self.assertTrue(production.startswith('python:3.14-slim'))
        self.assertNotRegex(production.split('\n', 1)[0], r'\bAS\b')
        self.assertNotRegex(production, r'(?m)^USER\s+')
        self.assertIn('DS-0002', dockerfile)
        self.assertIn('setpriv', dockerfile)
        ignore = (root / '.trivyignore').read_text()
        self.assertRegex(ignore, r'(?m)^DS-0002$')
        self.assertIn('chown', ignore)
        self.assertIn('appuser', ignore)
        self.assertIn('setpriv', ignore)
