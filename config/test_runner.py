"""Test runner with a fast password hasher, in the main process and in every parallel worker."""

from django.conf import settings
from django.test.runner import DiscoverRunner, ParallelTestSuite
from django.test.utils import override_settings

FAST_HASHER = 'django.contrib.auth.hashers.MD5PasswordHasher'


def _with_fast_hasher() -> list[str]:
    # The real hashers stay in the list, so a stored PBKDF2 hash still verifies.
    return [FAST_HASHER, *(h for h in settings.PASSWORD_HASHERS if h != FAST_HASHER)]


def _use_fast_hasher_in_worker() -> None:
    """Workers load the settings again, so what the main process changed does not reach them."""
    settings.PASSWORD_HASHERS = _with_fast_hasher()


class FastHashParallelTestSuite(ParallelTestSuite):
    process_setup = _use_fast_hasher_in_worker


class FastHashDiscoverRunner(DiscoverRunner):
    """
    Most tests create users, and PBKDF2 is slow on purpose.

    The hasher is set here and not in ``config.settings``: Django only loads ``TEST_RUNNER``
    for ``manage.py test``, so no environment variable can turn it on in a running service.
    """

    parallel_test_suite = FastHashParallelTestSuite

    def setup_test_environment(self, **kwargs):
        super().setup_test_environment(**kwargs)
        self._fast_hasher = override_settings(PASSWORD_HASHERS=_with_fast_hasher())
        self._fast_hasher.enable()

    def teardown_test_environment(self, **kwargs):
        self._fast_hasher.disable()
        super().teardown_test_environment(**kwargs)
