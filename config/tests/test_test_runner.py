from django.conf import global_settings, settings
from django.contrib.auth.hashers import check_password, identify_hasher, make_password
from django.test import SimpleTestCase

from config import settings as service_settings


class FastHasherTests(SimpleTestCase):
    def test_the_service_itself_never_uses_the_fast_hasher(self):
        configured = getattr(service_settings, 'PASSWORD_HASHERS', global_settings.PASSWORD_HASHERS)
        self.assertFalse([name for name in configured if 'MD5' in name or 'Unsalted' in name])
        self.assertEqual(configured[0], 'django.contrib.auth.hashers.PBKDF2PasswordHasher')

    def test_tests_use_the_fast_hasher_in_every_process(self):
        self.assertEqual(identify_hasher(make_password('pw')).algorithm, 'md5')
        self.assertEqual(settings.PASSWORD_HASHERS[1:], list(global_settings.PASSWORD_HASHERS))

    def test_a_pbkdf2_hash_still_verifies(self):
        encoded = make_password('pw', hasher='pbkdf2_sha256')
        self.assertTrue(check_password('pw', encoded))
        self.assertFalse(check_password('other', encoded))
