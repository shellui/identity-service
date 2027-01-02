"""Django core: secret, debug, hosts, apps, middleware, templates, email SMTP, static."""

import os
from datetime import timedelta

from django.core.exceptions import ImproperlyConfigured

from apps.federation.parsing import parse_instance_role
from config.allauth_provider_apps import ALLAUTH_SOCIALACCOUNT_PROVIDER_APPS
from config.settings.env import (
    BASE_DIR,
    _env_bool,
    _env_csv,
    _env_duration,
    _env_int,
    _env_positive_float,
    _env_str,
)

# Quick-start development settings - unsuitable for production
# See https://docs.djangoproject.com/en/6.0/howto/deployment/checklist/

# SECURITY WARNING: keep the secret key used in production secret!
_secret_key = os.getenv('SECRET_KEY', '').strip()
if not _secret_key:
    raise ImproperlyConfigured(
        '\n'
        'SECRET_KEY is not set — identity-service cannot start.\n'
        '\n'
        'Django uses this value to sign sessions and CSRF tokens. '
        'When JWT_PRIVATE_KEY is set, JWTs are signed with RS256 instead.\n'
        '\n'
        'How to fix:\n'
        '  1. Copy the example env file:\n'
        '       cp .env.example .env\n'
        '  2. Set SECRET_KEY in .env (or export it in your shell).\n'
        '  3. Generate a strong key:\n'
        '       python -c "from django.core.management.utils import '
        'get_random_secret_key; print(get_random_secret_key())"\n'
        '\n'
        'With Docker Compose, define SECRET_KEY in your .env file before '
        'running docker compose up.\n'
    )
SECRET_KEY = _secret_key

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = os.getenv('DEBUG', 'false').strip().lower() in {'1', 'true', 'yes', 'on'}

# Unset: this deployment only. ``global`` is an OpenID Provider. ``region`` trusts one upstream provider.
SHELLUI_INSTANCE_ROLE = parse_instance_role(os.getenv('SHELLUI_INSTANCE_ROLE', ''))

# One-time web bootstrap token for creating the first superuser when DEBUG=false.
# When unset, use `manage.py createsuperuser` instead of the public form at `/`.
SETUP_TOKEN = os.getenv('SETUP_TOKEN', '').strip()

# Comma-separated; use * for all hosts only in trusted networks. Example: app.example.com,127.0.0.1
ALLOWED_HOSTS = _env_csv('ALLOWED_HOSTS', ('localhost', '127.0.0.1'))
# Full origins with scheme (required for cross-site POST / CSRF). Example: https://app.example.com
_csrf_defaults = [
    'http://localhost:8000',
    'http://127.0.0.1:8000',
    'http://localhost:8001',
    'http://127.0.0.1:8001',
    'http://localhost:4000',
    'http://127.0.0.1:4000',
    'http://localhost:5173',
    'http://127.0.0.1:5173',
    'http://localhost:5174',
    'http://127.0.0.1:5174',
    'http://localhost:5175',
    'http://127.0.0.1:5175',
]
if SHELLUI_INSTANCE_ROLE != 'region':
    _csrf_defaults.append('https://admin.shellui.com')
CSRF_TRUSTED_ORIGINS = _env_csv('CSRF_TRUSTED_ORIGINS', tuple(_csrf_defaults))
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# Trusted reverse proxies (comma-separated IPs/CIDRs). X-Forwarded-For is honored for audit IP
# only when REMOTE_ADDR matches one of these entries. See docs/security-hardening.md.
TRUSTED_PROXY_IPS = _env_csv('TRUSTED_PROXY_IPS', ())

# Self-service DELETE /api/v1/user: access JWT ``iat`` must be within this age (not PATs).
SELF_SERVICE_ACCOUNT_DELETE_MAX_IAT_AGE = _env_duration(
    'SELF_SERVICE_ACCOUNT_DELETE_MAX_IAT_AGE',
    timedelta(minutes=5),
)

# Loopback OAuth redirect targets (127.0.0.1 / localhost / ::1) are allowed only when DEBUG or
# OAUTH_ALLOW_LOOPBACK_REDIRECTS=true (local CLI / dev shells).
OAUTH_ALLOW_LOOPBACK_REDIRECTS = _env_bool('OAUTH_ALLOW_LOOPBACK_REDIRECTS', DEBUG)

SCIM_ENABLED = _env_bool('SCIM_ENABLED', True)

# Application definition

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.sites',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'shellui_django.ui',
    'shellui_django.admin_sso',
    'allauth',
    'allauth.account',
    'allauth.socialaccount',
    *ALLAUTH_SOCIALACCOUNT_PROVIDER_APPS,
    'corsheaders',
    'rest_framework',
    'drf_spectacular',
    'drf_spectacular_sidecar',
    'apps.authapi',
    'apps.companies',
    'apps.scim',
    'apps.actions',
    'apps.federation',
    'apps.agents',
    'django_scim',
    'config.apps.ConfigConfig',
]

MIDDLEWARE = [
    'config.request_context.RequestIdMiddleware',
    'apps.authapi.middleware.LivenessMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'apps.federation.middleware.FederationCorsMiddleware',
    'corsheaders.middleware.CorsMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'allauth.account.middleware.AccountMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'apps.authapi.middleware.AdminLoginRateLimitMiddleware',
    'apps.federation.middleware.OpenIdProviderSessionMiddleware',
]

_auth_middleware_index = MIDDLEWARE.index('django.contrib.auth.middleware.AuthenticationMiddleware')
MIDDLEWARE.insert(_auth_middleware_index + 1, 'apps.scim.middleware.ScimBearerAuthMiddleware')
MIDDLEWARE.insert(_auth_middleware_index + 2, 'apps.authapi.middleware.StaffTotpAdminMiddleware')
MIDDLEWARE.append('config.telemetry.ShelluiSpanMiddleware')

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'

# Only loaded by `manage.py test`. It makes password hashing fast there.
TEST_RUNNER = 'config.test_runner.FastHashDiscoverRunner'

# Branded page for browsers, JSON under /api/ (config/errors.py).
CSRF_FAILURE_VIEW = 'config.errors.csrf_failure'

SITE_ID = 1

AUTHENTICATION_BACKENDS = [
    'django.contrib.auth.backends.ModelBackend',
    'allauth.account.auth_backends.AuthenticationBackend',
]

ACCOUNT_EMAIL_VERIFICATION = 'none'
ACCOUNT_SIGNUP_FIELDS = ['email*', 'password1*', 'password2*']
ACCOUNT_LOGIN_METHODS = {'email'}

SOCIALACCOUNT_ADAPTER = 'apps.authapi.social_account_adapter.ShellUISocialAccountAdapter'

# Transactional email (company access requests / enable notifications).
# Local default: print to console. Production: set EMAIL_HOST / EMAIL_BACKEND.
EMAIL_BACKEND = _env_str(
    'EMAIL_BACKEND',
    'config.email_backends.ConsoleEmailBackend' if DEBUG else 'django.core.mail.backends.smtp.EmailBackend',
)
EMAIL_HOST = _env_str('EMAIL_HOST', 'localhost')
EMAIL_PORT = _env_int('EMAIL_PORT', 25)
EMAIL_HOST_USER = os.getenv('EMAIL_HOST_USER', '')
EMAIL_HOST_PASSWORD = os.getenv('EMAIL_HOST_PASSWORD', '')
EMAIL_USE_TLS = _env_bool('EMAIL_USE_TLS', False)
EMAIL_USE_SSL = _env_bool('EMAIL_USE_SSL', False)
DEFAULT_FROM_EMAIL = _env_str('DEFAULT_FROM_EMAIL', 'noreply@localhost')
# Seconds before an SMTP connect, read or write gives up. Django's default is no timeout,
# so an unreachable mail server could hold a login request forever.
EMAIL_TIMEOUT = _env_positive_float('EMAIL_TIMEOUT', 10.0)

# Password validation
# https://docs.djangoproject.com/en/6.0/ref/settings/#auth-password-validators

AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]


# Internationalization
# https://docs.djangoproject.com/en/6.0/topics/i18n/

LANGUAGE_CODE = 'en-us'

TIME_ZONE = 'UTC'

USE_I18N = True

USE_TZ = True


# Static files (CSS, JavaScript, Images)
# https://docs.djangoproject.com/en/6.0/howto/static-files/

STATIC_URL = 'static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STATICFILES_DIRS = [BASE_DIR / 'static']

if DEBUG:
    # Local dev: serve assets from STATICFILES_DIRS without collectstatic.
    WHITENOISE_USE_FINDERS = True
    WHITENOISE_AUTOREFRESH = True

STORAGES = {
    'default': {
        'BACKEND': 'django.core.files.storage.FileSystemStorage',
    },
    'staticfiles': {
        'BACKEND': 'whitenoise.storage.CompressedStaticFilesStorage',
    },
}
