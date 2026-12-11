"""PROVISIONING_INVITATION_COMPANY_IDS parsing."""

from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase

from config.settings import _parse_invitation_company_ids


class InvitationCompanyIdParserTests(SimpleTestCase):
    def test_empty_is_no_companies(self):
        self.assertEqual(_parse_invitation_company_ids(''), frozenset())
        self.assertEqual(_parse_invitation_company_ids('  ,  '), frozenset())

    def test_parses_comma_separated_ids(self):
        self.assertEqual(_parse_invitation_company_ids('1, 2,1'), frozenset({1, 2}))

    def test_rejects_non_digits(self):
        for raw in ('abc', '1,abc', '1.5', '-1', '1, 2a', '1e2'):
            with self.assertRaises(ImproperlyConfigured):
                _parse_invitation_company_ids(raw)
