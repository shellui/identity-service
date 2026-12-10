"""Shared navigation overlay schema must accept the Shellui shell record shape."""

from __future__ import annotations

import json
import re
from pathlib import Path

from django.test import SimpleTestCase

from apps.authapi.navigation_overlay import (
    RESERVED_PATH_SEGMENTS,
    OverlayValidationError,
    validate_navigation_overlay,
)

SCHEMA_DIR = Path(__file__).resolve().parents[1] / 'schemas'
SCHEMA_PATH = SCHEMA_DIR / 'navigation-overlay.v1.json'
EXAMPLE_PATH = SCHEMA_DIR / 'shell-navigation-overlay.v1.example.json'
DOC_PATH = Path(__file__).resolve().parents[3] / 'docs' / 'navigation-overlay.md'
_JSON_BLOCK = re.compile(r'```json\n(.*?)```', re.DOTALL)


class NavigationOverlayContractTests(SimpleTestCase):
    def setUp(self):
        self.schema = json.loads(SCHEMA_PATH.read_text())
        self.example = json.loads(EXAMPLE_PATH.read_text())

    def test_schema_is_third_party_only_and_matches_the_shell_record(self):
        app = self.schema['$defs']['installedApp']
        required = set(app['required'])
        self.assertTrue(
            {
                'id',
                'name',
                'origin',
                'url',
                'path',
                'thirdParty',
                'capabilities',
                'installedAt',
                'updatedAt',
            }.issubset(required)
        )
        self.assertNotIn('firstParty', app['properties'])
        self.assertNotIn('iconUrl', app['properties'])
        self.assertEqual(app['properties']['thirdParty']['const'], True)
        self.assertFalse(app['additionalProperties'])
        self.assertNotIn('auth', app['properties']['capabilities']['items']['enum'])
        self.assertEqual(
            set(app['properties']['capabilities']['items']['enum']),
            {'theme', 'locale', 'ui', 'navigate', 'storage', 'ai', 'app-token'},
        )
        self.assertEqual(
            app['properties']['appId']['pattern'],
            '^[a-z0-9]+(?:-[a-z0-9]+)*(?:/[a-z0-9]+(?:-[a-z0-9]+)*)?$',
        )
        self.assertNotIn('appId', required)
        self.assertEqual(self.schema['properties']['installedApps']['maxItems'], 100)

    def test_shell_example_validates_and_preserves_shell_fields(self):
        cleaned = validate_navigation_overlay(self.example)
        app = cleaned['installedApps'][0]
        self.assertEqual(app['id'], 'notes')
        self.assertEqual(app['origin'], 'https://notes.example.com')
        self.assertEqual(app['url'], 'https://notes.example.com/app')
        self.assertEqual(app['path'], 'notes')
        self.assertEqual(app['icon'], 'https://notes.example.com/icon.svg')
        self.assertIs(app['thirdParty'], True)
        self.assertEqual(app['capabilities'], ['theme', 'locale', 'ui', 'storage'])
        self.assertEqual(app['installedAt'], '2026-11-20T02:43:00.000Z')
        self.assertEqual(app['updatedAt'], '2026-11-20T02:43:00.000Z')
        self.assertNotIn('firstParty', app)
        self.assertNotIn('auth', app['capabilities'])

    def test_schema_and_validator_reject_auth_and_first_party(self):
        first_party = json.loads(json.dumps(self.example))
        first_party['installedApps'][0]['firstParty'] = True
        with self.assertRaises(OverlayValidationError) as raised:
            validate_navigation_overlay(first_party)
        self.assertIn('firstParty', raised.exception.message)

        with_auth = json.loads(json.dumps(self.example))
        with_auth['installedApps'][0]['capabilities'] = ['theme', 'auth']
        with self.assertRaises(OverlayValidationError) as raised:
            validate_navigation_overlay(with_auth)
        self.assertIn('auth', raised.exception.message)

    def test_reserved_segments_match_the_shell_list(self):
        # The shell keeps the same list in packages/sdk (RESERVED_PATH_SEGMENTS). Its contract
        # test reads the same schema description, so a change on one side fails on the other.
        shell_segments = {'admin', '__settings', 'legal', 'files', 'login', 'marketplace', 'settings'}
        self.assertEqual(set(RESERVED_PATH_SEGMENTS), shell_segments)
        description = self.schema['$defs']['installedApp']['properties']['path']['description']
        for segment in shell_segments:
            self.assertIn(segment, description)

    def test_refuses_what_the_shell_validator_refuses(self):
        # Mirrors the cases in packages/sdk/src/marketplace/overlayContract.spec.ts.
        def with_app(**changes):
            doc = json.loads(json.dumps(self.example))
            doc['installedApps'][0].update(changes)
            return doc

        refused = [
            with_app(thirdParty=False),
            with_app(safeForAuthToken=True),
            with_app(url='http://notes.example.com/app', origin='http://notes.example.com'),
            with_app(url='https://127.0.0.1/app', origin='https://127.0.0.1'),
            with_app(origin='https://other.example.com'),
        ]
        for path in (
            'admin',
            'Admin/x',
            '__settings',
            'legal/terms',
            'files',
            'login',
            'marketplace',
            'settings',
            '../x',
            'a/..',
            '/a//b',
        ):
            refused.append(with_app(path=path))
        for doc in refused:
            with self.subTest(app=doc['installedApps'][0]):
                with self.assertRaises(OverlayValidationError):
                    validate_navigation_overlay(doc)

    def test_published_page_matches_per_user_company_third_party_contract(self):
        page = DOC_PATH.read_text()
        lowered = page.lower()
        self.assertNotIn('firstparty', lowered)
        for phrase in (
            'shared by every company',
            'shared across',
            'every company that account belongs to',
            'one json document per account',
            'cross-company',
        ):
            self.assertNotIn(phrase, lowered, phrase)
        self.assertNotIn('iconUrl', page)
        self.assertIn('per user and company', lowered)
        self.assertIn('third-party only', lowered)
        self.assertIn('`auth` is not accepted', page)
        documents = []
        for block in _JSON_BLOCK.findall(page):
            data = json.loads(block)
            if isinstance(data, dict) and 'version' in data:
                documents.append(validate_navigation_overlay(data))
        self.assertEqual(len(documents), 1)
        app = documents[0]['installedApps'][0]
        self.assertIs(app['thirdParty'], True)
        self.assertNotIn('auth', app['capabilities'])

    def test_stray_document_keys_are_refused(self):
        doc = json.loads(json.dumps(self.example))
        doc['extra'] = 1
        with self.assertRaises(OverlayValidationError):
            validate_navigation_overlay(doc)

    def test_app_id_and_app_token_round_trip(self):
        document = json.loads(json.dumps(self.example))
        document['installedApps'][0]['appId'] = 'acme/notes'
        document['installedApps'][0]['capabilities'] = ['theme', 'app-token']
        app = validate_navigation_overlay(document)['installedApps'][0]
        self.assertEqual(app['appId'], 'acme/notes')
        self.assertEqual(app['capabilities'], ['theme', 'app-token'])
        self.assertNotIn('appId', validate_navigation_overlay(self.example)['installedApps'][0])

    def test_app_id_must_be_a_lowercase_catalog_slug(self):
        for bad in ('Acme/Notes', 'a/b/c', 'app:notes', '', 42, 'a' * 81, 'notes_1'):
            document = json.loads(json.dumps(self.example))
            document['installedApps'][0]['appId'] = bad
            with self.subTest(bad=bad), self.assertRaises(OverlayValidationError) as raised:
                validate_navigation_overlay(document)
            self.assertIn('appId', raised.exception.message)
