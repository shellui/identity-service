"""Third-party GitHub Actions are pinned to a full commit SHA."""

from __future__ import annotations

import re
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

_USES = re.compile(r'^\s*(?:-\s*)?uses:\s*(\S+)')
_SHA = re.compile(r'^[0-9a-f]{40}$')


class GitHubActionsPinTests(SimpleTestCase):
    def test_workflow_uses_are_pinned_to_a_commit_sha(self):
        root = Path(settings.BASE_DIR) / '.github' / 'workflows'
        failures: list[str] = []
        for path in sorted(root.glob('*.yml')):
            for lineno, line in enumerate(path.read_text().splitlines(), 1):
                if line.lstrip().startswith('#'):
                    continue
                match = _USES.match(line)
                if match is None:
                    continue
                value = match.group(1)
                if value.startswith('./'):
                    continue
                ref = value.split('@', 1)[1] if '@' in value else ''
                if not _SHA.fullmatch(ref):
                    rel = path.relative_to(settings.BASE_DIR)
                    failures.append(f'{rel}:{lineno}: {value}')
        self.assertEqual(
            failures,
            [],
            'uses: must be a 40-character commit SHA:\n' + '\n'.join(failures),
        )
