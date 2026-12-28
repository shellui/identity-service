"""Settings modules must assign each top-level name only once (issue #77)."""

import ast
from collections import Counter
from pathlib import Path
from unittest import TestCase

SETTINGS_DIR = Path(__file__).resolve().parents[1] / 'settings'


def _top_level_names(tree: ast.Module):
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                yield target.id


def _settings_modules():
    return sorted(path for path in SETTINGS_DIR.glob('*.py') if path.name != '__init__.py')


class SettingsDuplicateAssignmentTests(TestCase):
    def test_no_duplicate_top_level_assignments(self):
        duplicates = []
        assigned_in = {}
        for path in _settings_modules():
            tree = ast.parse(path.read_text(encoding='utf-8'))
            counts = Counter(_top_level_names(tree))
            file_duplicates = sorted(name for name, count in counts.items() if count > 1)
            if file_duplicates:
                duplicates.append(f'{path.name}: {file_duplicates}')
            for name in counts:
                assigned_in.setdefault(name, []).append(path.name)
        cross_file = sorted(
            f'{name} ({", ".join(files)})'
            for name, files in assigned_in.items()
            if len(files) > 1
        )
        self.assertEqual(duplicates, [], f'Assigned more than once in a settings module: {duplicates}')
        self.assertEqual(cross_file, [], f'Assigned in more than one settings module: {cross_file}')
