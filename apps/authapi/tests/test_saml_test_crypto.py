"""Tests for the SAML ACS test helper."""

from django.test import SimpleTestCase

from apps.authapi.tests.saml_test_crypto import TestIdPCredentials, generate_test_idp_credentials


class X509CertOneLineTests(SimpleTestCase):
    def test_generated_certificate_drops_only_pem_boundaries(self):
        creds = generate_test_idp_credentials()
        pem = creds.certificate_pem.decode('utf-8')
        self.assertIn('-----BEGIN CERTIFICATE-----', pem)
        self.assertIn('-----END CERTIFICATE-----', pem)
        body = ''.join(
            line.strip()
            for line in pem.splitlines()
            if line.strip()
            and line.strip() not in ('-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----')
        )
        self.assertEqual(creds.x509cert_one_line, body)
        self.assertTrue(creds.x509cert_one_line)
        self.assertNotIn('-----', creds.x509cert_one_line)

    def test_keeps_a_body_line_that_contains_end(self):
        pem = (
            '-----BEGIN CERTIFICATE-----\n'
            'AAA\n'
            'xxENDyy\n'
            'BBB\n'
            '-----END CERTIFICATE-----\n'
        )
        creds = TestIdPCredentials(
            entity_id='https://idp.test.example/entity',
            private_key_pem=b'',
            certificate_pem=pem.encode('utf-8'),
        )
        self.assertEqual(creds.x509cert_one_line, 'AAAxxENDyyBBB')
        dropped_by_old_helper = ''.join(
            line for line in pem.splitlines() if 'BEGIN' not in line and 'END' not in line
        )
        self.assertEqual(dropped_by_old_helper, 'AAABBB')
