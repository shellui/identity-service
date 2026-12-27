import json
import logging
import uuid
import urllib.request
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ObjectDoesNotExist
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in
from django.contrib.sites.models import Site
from django.db import IntegrityError
from django.db.models import Count, Q
from django.shortcuts import render
from django.urls import reverse
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt, csrf_protect
from allauth.socialaccount.models import SocialApp, SocialAccount
from apps.authapi.openapi_admin import ADMIN_API_ERRORS, mcp_extend_schema_kwargs
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema, extend_schema_view
from rest_framework import status
from rest_framework.permissions import AllowAny

from .permissions import ShellUIPermission
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import InvalidToken, TokenError
from .app_tokens import KIND_PAT, KIND_SESSION, app_audience, apply_supabase_claims
from .tokens import ShellUIAccessToken, ShellUIAppAccessToken, ShellUIRefreshToken

from . import metrics as auth_metrics
from config.request_context import url_without_query
from apps.companies.group_graph import effective_group_display_names_for_user, effective_group_ids_for_user
from apps.companies.group_display_name import first_display_name_conflict
from apps.companies.models import Company, CompanyGroup, CompanyOAuthClient, CompanyOAuthRedirect
from apps.companies.oauth_client_uniqueness import (
    compute_dedupe_key_for_new_app,
    find_duplicate_company_oauth_client,
    find_duplicate_for_social_app,
)
from apps.companies.access import (
    ERROR_INVITATION_REVOKED,
    ERROR_LAST_ENABLED_OWNER,
    MSG_INVITATION_REVOKED,
    JoinDecision,
    apply_company_join,
    is_company_access_enabled,
    is_last_enabled_owner,
    is_login_blocked_by_revoked_invitation,
    notify_user_access_enabled,
    set_company_access,
)
from apps.companies.redirect_allowlist import (
    append_oauth_error_params,
    client_redirect_error_code,
    is_custom_scheme_redirect,
    loopback_client_bounce_url_for_oauth_error,
    normalize_allowlist_origin,
    validate_redirect_to_for_company,
    validate_redirect_uri_for_company,
)
from apps.authapi.signin_error import request_wants_html, signin_error_response
from .client_pkce import (
    PkceError,
    error_code_for_pkce_message,
    parse_client_pkce,
    presented_pkce_error,
)
from .desktop_return import client_redirect_reports_success, client_redirect_response
from .login_audit import LoginOutcome, oauth_provider_redirect_uri, record_login_event
from .oauth_state import (
    apple_oauth_bridge_cookie_value,
    build_oauth_state,
    consume_apple_oauth_bridge_payload,
    consume_apple_form_post_state_once,
    consume_oauth_pkce_verifier,
    oauth_state_nonce_cookie_value,
    parse_oauth_state,
    stash_apple_oauth_bridge_payload,
    stash_oauth_pkce_verifier,
    verify_oauth_state_request,
)
from .oauth_allauth import split_pkce_authorize_params
from .oauth_errors import ShelluiOAuthError
from .oauth_user import OAuthProfile, extract_oauth_profile, resolve_oauth_user
from .oauth_confirm import build_oauth_confirm_token, parse_oauth_confirm_token
from .oauth_session_code import (
    OAUTH_SESSION_CODE_PARAM,
    build_code_redirect_url,
    create_oauth_session_delivery_code,
    redeem_oauth_session_code,
)
from .refresh_sessions import (
    bind_access_session,
    denylist_access_jti,
    register_refresh_session,
    revoke_refresh_by_jti,
    revoke_refresh_session,
    revoke_session_by_sid,
    validate_refresh_session,
)
from .authentication import ShellUIJWTAuthentication
from .models import PersonalAccessToken, UserPreference
from .user_activity import touch_user_last_seen
from .throttling import rate_limit
from .oauth import (
    OAuthTokenBundle,
    build_authorize_url,
    exchange_code_for_token,
    fetch_provider_userinfo,
    get_provider_config,
    get_social_app_for_client,
    resolve_oauth_client,
    should_skip_oauth_confirm,
    social_app_catalog_slug,
)
from .provider_registry import (
    get_provider_catalog,
    resolve_catalog_slug,
    supported_oauth_provider_slugs,
    validate_extra_settings,
)
from .serializers import (
    ProviderAuthorizeSerializer,
    ProviderCallbackSerializer,
    ShellUIOAuthExchangeSerializer,
    ShellUIOAuthSessionExchangeSerializer,
    ShellUILogoutSerializer,
    ShellUIRefreshTokenSerializer,
    ShellUIOpenAPISerializer,
    ShellUIAdminGroupCreateSerializer,
    ShellUIAdminGroupUpdateSerializer,
    ShellUIAdminOAuthClientCreateSerializer,
    ShellUIAdminOAuthSocialAppCreateSerializer,
    ShellUIAdminOAuthSocialAppUpdateSerializer,
    ShellUIAdminOAuthClientUpdateSerializer,
    ShellUIAdminOAuthRedirectCreateSerializer,
    ShellUIAdminOAuthRedirectUpdateSerializer,
    ShellUIHostingOAuthRedirectSyncSerializer,
    ShellUIAdminStatsSerializer,
    ShellUIHostingOAuthRedirectDeleteSerializer,
    ShellUIPersonalAccessTokenCreateSerializer,
    ShellUIAdminScimTokenCreateSerializer,
    ShellUIAdminAuthMethodsUpdateSerializer,
    ShellUIAdminUserUpdateSerializer,
    ShellUIUserDeleteSerializer,
    ShellUIUserProfileUpdateSerializer,
    UserPreferenceSerializer,
)
from apps.scim.models import CompanyScimToken, ScimProvisioningEvent
from apps.scim.provisioning_events import (
    OPERATION_CREATE,
    OPERATION_RENAME,
    last_provisioning_error_payload,
    recent_provisioning_events_payload,
    record_group_display_name_conflict,
)
from apps.scim.tokens import generate_scim_token
from apps.actions.scim_hooks import (
    emit_group_created,
    emit_group_deleted,
    emit_group_membership_changed,
    emit_group_updated,
)
from apps.actions.user_hooks import (
    emit_oauth_user_created_if_new,
    emit_user_updated_if_changed,
    profile_snapshot,
)
from .account_lifecycle import delete_user_for_company
from .self_service_delete import (
    LAST_COMPANY_OWNER,
    check_self_service_account_delete_allowed,
    sole_owner_companies,
)

User = get_user_model()
logger = logging.getLogger(__name__)
logger = logging.getLogger(__name__)

# Client-supplied user_metadata merges cannot set these; they are derived from Django / company state.
_SHELLUI_JWT_PRIVILEGED_METADATA_KEYS = frozenset({'is_staff', 'is_superuser', 'is_company_owner', 'is_company_admin', 'groups'})

# Only Django admin may change these. No REST API writes them.
ADMIN_ONLY_USER_FIELDS = ('is_staff', 'is_superuser')


def admin_only_user_fields_response(data) -> Response | None:
    """400 ``admin_only_field`` when a REST body tries to set ``is_staff`` or ``is_superuser``."""
    if not hasattr(data, 'keys'):
        return None
    present = [name for name in ADMIN_ONLY_USER_FIELDS if name in data]
    if not present:
        return None
    return Response(
        {
            'error': f'{" and ".join(present)} can only be changed in Django admin.',
            'error_code': 'admin_only_field',
            'fields': present,
        },
        status=status.HTTP_400_BAD_REQUEST,
    )


def _is_user_company_owner(user: User, company: Company) -> bool:
    return company.owners.filter(pk=user.pk).exists()


def _apply_display_name(user: User, user_metadata: dict) -> None:
    """The Django user row is the source of truth for the name, not cached metadata."""
    display_name = user.get_full_name() or user.get_username()
    user_metadata['name'] = display_name
    user_metadata['full_name'] = display_name


def _notify_user_logged_in_for_oauth(request, user: User) -> None:
    """
    OAuth success paths do not call django.contrib.auth.login(), so Django never emits
    user_logged_in and last_login stays stale. Fire the same signal so built-in
    update_last_login runs (and any other user_logged_in receivers).
    """
    user_logged_in.send(sender=user.__class__, request=request, user=user)
    touch_user_last_seen(user)
    from apps.federation.session import remember_provider_session

    remember_provider_session(request, user)


def _last_seen_at_for_user(user: User) -> str | None:
    """ISO 8601 timestamp from UserActivity, or None if never recorded."""
    try:
        ts = user.activity.last_seen_at
    except ObjectDoesNotExist:
        return None
    if ts is None:
        return None
    return ts.isoformat()


def _enrich_user_metadata_avatar(user: User, user_metadata: dict) -> None:
    """
    Fill user_metadata['avatar_url'] from cache, then linked SocialAccount extra_data (GitHub
    avatar_url, etc.). SPA OAuth (SocialLoginView) used to skip caching; this also fixes GET /user.
    """
    explicit = _normalize_avatar_url(user_metadata.get('avatar_url'))
    user_metadata['avatar_url'] = _resolve_avatar_url_for_jwt(user, explicit)


def _user_preferences_payload(user: User) -> dict:
    preference, _ = UserPreference.objects.get_or_create(user=user)
    return {
        'themeName': preference.theme_name,
        'language': preference.language,
        'region': preference.region,
        'colorScheme': preference.color_scheme,
    }


def _user_group_names(user: User, company: Company) -> list[str]:
    return effective_group_display_names_for_user(user, company)


def _admin_user_group_rows(user: User, company: Company) -> list[dict]:
    group_ids = effective_group_ids_for_user(user, company)
    if not group_ids:
        return []
    return list(
        CompanyGroup.objects.filter(company=company, pk__in=group_ids)
        .values('id', 'display_name')
        .order_by('display_name')
    )


def _oauth_id_token_invalid_response(
    *,
    request,
    provider: str,
    company: Company,
    client_tz: str = '',
    client_dev: str | None = None,
    redirect_to_raw: str | None = None,
) -> Response:
    detail = 'OAuth identity token could not be verified.'
    record_login_event(
        request=request,
        outcome=LoginOutcome.FAILURE,
        provider=provider,
        user=None,
        company=company,
        failure_reason='oauth_id_token_invalid',
        client_timezone=client_tz,
        client_device_id=client_dev,
    )
    bounced = _shellui_oauth_bounce_or_json(
        request,
        message=detail,
        error_code='oauth_id_token_invalid',
        redirect_to_raw=redirect_to_raw,
        company=company,
    )
    if isinstance(bounced, HttpResponseRedirect) or request_wants_html(request):
        return bounced
    return Response({'detail': detail, 'error_code': 'oauth_id_token_invalid'}, status=status.HTTP_400_BAD_REQUEST)


def _oauth_provider_error_response(
    *,
    request,
    exc: ShelluiOAuthError,
    provider: str,
    company: Company,
    client_tz: str = '',
    client_dev: str | None = None,
    redirect_to_raw: str | None = None,
):
    record_login_event(
        request=request,
        outcome=LoginOutcome.FAILURE,
        provider=provider,
        user=None,
        company=company,
        failure_reason=exc.code,
        client_timezone=client_tz,
        client_device_id=client_dev,
    )
    return _shellui_oauth_bounce_or_json(
        request,
        message=exc.message,
        status_code=exc.status_code,
        error_code=exc.code,
        redirect_to_raw=redirect_to_raw,
        company=company,
    )


_SUBJECT_BOUND_ALLAUTH_IDS = frozenset({'openid_connect', 'okta', 'auth0', 'google'})


def _openid_connect_scope_includes_openid(social_app) -> bool:
    """True when the OpenID Connect app's effective scope includes ``openid``."""
    from allauth.socialaccount.providers import registry
    from django.http import HttpRequest

    request = HttpRequest()
    provider = registry.get_class('openid_connect')(request, app=social_app)
    scope = provider.get_scope()
    return any(str(part).strip() == 'openid' for part in scope)


def _missing_id_token_is_fatal(entry, social_app) -> bool:
    """Okta and Auth0 always require an id_token. OIDC does when scope includes openid."""
    if entry is None:
        return False
    if entry.allauth_id in {'okta', 'auth0'}:
        return True
    if entry.allauth_id != 'openid_connect':
        return False
    return _openid_connect_scope_includes_openid(social_app)


def _login_id_token_claims(
    *,
    provider: str,
    token_bundle: OAuthTokenBundle,
    company_id: int,
    company_oauth_client_id: int | None,
) -> dict | None:
    """Claims from one Shellui verification. None means the login must be rejected.

    A missing id_token raises ``oauth_id_token_missing`` for Okta, Auth0, and for
    OpenID Connect apps whose scope includes ``openid``. Other providers keep the
    previous allow-empty behavior.
    """
    resolved = resolve_oauth_client(
        provider,
        company_id=company_id,
        company_oauth_client_id=company_oauth_client_id,
    )
    from apps.authapi.oauth_errors import OAuthIdTokenError
    from apps.authapi.oauth_id_token import verified_login_id_token_claims
    from apps.authapi.oauth_idp_policy import requires_verified_id_token_for_login

    entry = resolved.catalog_entry
    raw = (token_bundle.id_token or '').strip()
    social_app = get_social_app_for_client(resolved)
    if not raw:
        if _missing_id_token_is_fatal(entry, social_app):
            raise OAuthIdTokenError(
                'The identity provider did not return an id_token.',
                code='oauth_id_token_missing',
            )
        return {}
    if not requires_verified_id_token_for_login(entry):
        return {}
    claims = verified_login_id_token_claims(
        entry=entry,
        social_app=social_app,
        id_token_raw=raw,
        userinfo={},
    )
    return claims or None


def _oauth_subject_mismatch(entry, userinfo: dict, id_claims: dict) -> bool:
    if entry is None or entry.allauth_id not in _SUBJECT_BOUND_ALLAUTH_IDS or not id_claims:
        return False
    claim_sub = id_claims.get('sub')
    if not isinstance(claim_sub, str) or not claim_sub.strip():
        return False
    info_sub = userinfo.get('sub') if isinstance(userinfo, dict) else None
    if not isinstance(info_sub, str) or not info_sub.strip():
        return True
    return info_sub.strip() != claim_sub.strip()


def _resolve_oauth_login_user(
    *,
    provider: str,
    company: Company,
    userinfo: dict,
    token_bundle: OAuthTokenBundle,
    company_oauth_client_id: int | None,
    id_token_claims: dict | None = None,
) -> tuple[User | None, bool, OAuthProfile | None, str | None, str | None]:
    resolved = resolve_oauth_client(
        provider,
        company_id=company.id,
        company_oauth_client_id=company_oauth_client_id,
    )
    social_app = get_social_app_for_client(resolved)
    from apps.authapi.oauth_id_token import verified_login_id_token_claims
    from apps.authapi.oauth_idp_policy import requires_verified_id_token_for_login

    if id_token_claims is None:
        id_claims = verified_login_id_token_claims(
            entry=resolved.catalog_entry,
            social_app=social_app,
            id_token_raw=token_bundle.id_token,
            userinfo=userinfo,
        )
        if (
            token_bundle.id_token
            and requires_verified_id_token_for_login(resolved.catalog_entry)
            and not id_claims
        ):
            return None, False, None, 'OAuth identity token could not be verified.', 'oauth_id_token_invalid'
    else:
        id_claims = id_token_claims
    if _oauth_subject_mismatch(resolved.catalog_entry, userinfo, id_claims):
        return (
            None,
            False,
            None,
            'OAuth userinfo subject does not match the identity token.',
            'oauth_subject_mismatch',
        )
    profile, perror = extract_oauth_profile(
        provider,
        userinfo,
        token_bundle.access_token,
        tenant=resolved.tenant,
        id_token_claims=id_claims,
        catalog_entry=resolved.catalog_entry,
        social_app=social_app,
    )
    if perror or profile is None:
        return None, False, None, perror or 'Invalid provider profile.', 'oauth_identity_failed'
    if is_login_blocked_by_revoked_invitation(company, profile.email):
        return None, False, profile, MSG_INVITATION_REVOKED, ERROR_INVITATION_REVOKED
    user, created, uerror, uerror_code = resolve_oauth_user(
        provider=provider,
        profile=profile,
        catalog_entry=resolved.catalog_entry,
    )
    if uerror or user is None:
        return None, False, profile, uerror, uerror_code
    return user, created, profile, None, None


def _normalize_avatar_url(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _resolve_avatar_url_for_jwt(user: User, explicit: str | None = None) -> str | None:
    """Resolve profile image URL for Shellui JWT user_metadata (callback, refresh, rotation)."""
    url = _normalize_avatar_url(explicit)
    if url:
        return url
    cache_key = f"shellui:user_metadata:{user.id}"
    cached = cache.get(cache_key) or {}
    url = _normalize_avatar_url(cached.get('avatar_url') if isinstance(cached, dict) else None)
    if url:
        return url
    for account in SocialAccount.objects.filter(user=user):
        extra = account.extra_data or {}
        if not isinstance(extra, dict):
            continue
        url = _normalize_avatar_url(
            extra.get('avatar_url') or extra.get('picture') or extra.get('photo')
        )
        if url:
            return url
    return None


def _resolve_auth_provider_for_jwt(
    user: User,
    oauth_provider: str | None = None,
    prior_auth_provider: str | None = None,
) -> str:
    """OAuth callback provider wins; on refresh, keep prior JWT provider (e.g. github), not 'refresh'."""
    for candidate in (oauth_provider, prior_auth_provider):
        if isinstance(candidate, str) and candidate.strip():
            p = candidate.strip().lower()
            if p != 'refresh':
                return p
    account = SocialAccount.objects.filter(user=user).order_by('pk').first()
    if account and getattr(account, 'provider', None):
        return str(account.provider).lower()
    return 'refresh'


def _resolve_token_delivery(*, request=None, stored: str | None = None) -> str:
    for candidate in (
        stored,
        request.GET.get('token_delivery') if request is not None else None,
    ):
        if isinstance(candidate, str):
            normalized = candidate.strip().lower()
            if normalized in {'code', 'fragment'}:
                return normalized
    return settings.OAUTH_TOKEN_DELIVERY


def _refuse_deleting_company(company: Company) -> None:
    """No new tokens for a company flagged for deletion."""
    from apps.companies.deletion import is_company_deleting

    if is_company_deleting(company):
        raise PermissionDenied('This company is being deleted.')


def _issue_tokens(user: User, company: Company, *, family_id: uuid.UUID | None = None) -> dict:
    _refuse_deleting_company(company)
    user_payload = {
        'id': user.id,
        'email': user.email,
        'username': user.get_username(),
        'full_name': user.get_full_name() or user.get_username(),
    }
    refresh = ShellUIRefreshToken.for_user(user)
    refresh['user'] = user_payload
    refresh['company_id'] = company.id
    session = register_refresh_session(
        user=user,
        company=company,
        refresh=refresh,
        family_id=family_id,
    )
    access = refresh.access_token
    access['user'] = user_payload
    access['company_id'] = company.id
    apply_supabase_claims(access, user, KIND_SESSION)
    bind_access_session(access=access, session_id=session.id)
    return {
        'refresh': str(refresh),
        'access': str(access),
        'user': user_payload,
    }


def _parse_company_oauth_client_id(value: str | None) -> int | None:
    if value is None:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def _company_oauth_clients(company: Company) -> list[CompanyOAuthClient]:
    rows = list(
        CompanyOAuthClient.objects.filter(company=company, is_active=True)
        .exclude(social_app__client_id='')
        .select_related('social_app')
        .order_by('social_app__provider', 'social_app__name', 'id')
    )
    filtered: list[CompanyOAuthClient] = []
    for row in rows:
        provider = str(row.social_app.provider).strip().lower()
        if provider == 'saml':
            filtered.append(row)
            continue
        if str(row.social_app.secret).strip():
            filtered.append(row)
    return filtered


def _social_app_matches_catalog_entry(social_app: SocialApp, entry) -> bool:
    if str(social_app.provider).strip().lower() != entry.allauth_id.lower():
        return False
    if entry.allauth_id == 'openid_connect':
        settings_data = social_app.settings if isinstance(getattr(social_app, 'settings', None), dict) else {}
        catalog_slug = str(settings_data.get('catalog_slug') or '').strip().lower()
        if catalog_slug and catalog_slug == entry.docs_slug.lower():
            return True
        sub = str(getattr(social_app, 'provider_id', '') or '').strip().lower()
        return sub == entry.social_app_provider_id().lower()
    return True


def _get_company_oauth_client(
    company: Company,
    provider: str,
    company_oauth_client_id: int | None,
) -> tuple[CompanyOAuthClient | None, str | None]:
    if company_oauth_client_id is None:
        return None, None
    entry = resolve_catalog_slug(provider)
    row = (
        CompanyOAuthClient.objects.filter(
            pk=company_oauth_client_id,
            company=company,
            is_active=True,
        )
        .exclude(social_app__client_id='')
        .select_related('social_app')
        .first()
    )
    if row and entry and entry.allauth_id != 'saml' and not str(row.social_app.secret).strip():
        row = None
    if row and entry and _social_app_matches_catalog_entry(row.social_app, entry):
        return row, None
    return None, 'Requested company_oauth_client_id is not available for this provider.'


def _enabled_oauth_providers(company: Company) -> list[str]:
    slugs: set[str] = set()
    for row in _company_oauth_clients(company):
        slugs.add(social_app_catalog_slug(row.social_app))
    return sorted(slugs)


def _supported_oauth_providers() -> list[str]:
    return sorted(supported_oauth_provider_slugs())


def _oauth_client_payload(row: CompanyOAuthClient) -> dict:
    social_app_settings = row.social_app.settings or {}
    if not isinstance(social_app_settings, dict):
        social_app_settings = {}
    return {
        'id': row.id,
        'provider': social_app_catalog_slug(row.social_app),
        'allauth_provider': row.social_app.provider,
        'label': row.social_app.name,
        'client_id': row.social_app.client_id,
        'tenant': str(social_app_settings.get('tenant') or ''),
        'social_app_id': row.social_app_id,
        'is_active': row.is_active,
        'created_at': row.created_at,
        'updated_at': row.updated_at,
    }


def _oauth_social_app_payload(company: Company, app: SocialApp, *, request=None) -> dict:
    mapping = (
        CompanyOAuthClient.objects.filter(company=company, social_app=app)
        .order_by('-id')
        .first()
    )
    app_settings = app.settings if isinstance(app.settings, dict) else {}
    payload = {
        'id': app.id,
        'provider': social_app_catalog_slug(app),
        'allauth_provider': app.provider,
        'provider_id': str(getattr(app, 'provider_id', '') or ''),
        'name': app.name,
        'client_id': app.client_id,
        'tenant': str(app_settings.get('tenant') or ''),
        'extra_settings': _public_extra_settings_for_app(app),
        'is_linked': mapping is not None,
        'mapping_id': mapping.id if mapping is not None else None,
        'mapping_is_active': bool(mapping.is_active) if mapping is not None else False,
    }
    if str(app.provider).strip().lower() == 'saml' and request is not None:
        from apps.authapi.saml.utils import sp_public_urls

        payload['saml'] = sp_public_urls(
            request,
            str(app.client_id),
            settings_data=app_settings,
        )
    return payload


def _identity_oauth_callback_url(request) -> str:
    return oauth_provider_redirect_uri(request)


def _catalog_provider_payload(request, entry) -> dict:
    return {
        'docs_slug': entry.docs_slug,
        'name': entry.name,
        'tier': entry.tier,
        'legacy': entry.legacy,
        'hidden': entry.hidden,
        'replaced_by': entry.replaced_by,
        'protocol': entry.protocol,
        'supported': entry.supported,
        'unsupported_reason': entry.unsupported_reason,
        'icon': entry.icon,
        'docs_url': entry.docs_url,
        'console_url': entry.console_url,
        'callback_url': _identity_oauth_callback_url(request),
        'extra_settings_schema': [
            {
                'name': field.name,
                'type': field.type,
                'required': field.required,
                'secret': field.secret,
            }
            for field in entry.extra_settings_schema
        ],
        'multiple_allowed': entry.multiple_allowed,
    }


def _merge_social_app_settings(
    entry, validated: dict, *, existing: dict | None = None
) -> tuple[dict, str | None, str | None]:
    base = dict(existing or {})
    tenant = str(validated.get('tenant') or '').strip()
    if tenant:
        base['tenant'] = tenant
    elif 'tenant' in validated:
        base.pop('tenant', None)
    extra_input = dict(validated.get('extra_settings') or {})
    if tenant and 'tenant' not in extra_input:
        extra_input.setdefault('tenant', tenant)
    normalized, errors = validate_extra_settings(entry, extra_input, partial=bool(existing))
    if errors:
        code = (
            'oauth_setting_not_allowed'
            if any('not allowed' in item for item in errors)
            else 'oauth_extra_settings_invalid'
        )
        return base, '; '.join(errors), code
    for key, value in normalized.items():
        if key == 'catalog_slug':
            continue
        base[key] = value
    base['catalog_slug'] = entry.docs_slug
    return base, None, None


def _oauth_duplicate_provider_response(existing_social_app_id: int) -> Response:
    return Response(
        {
            'error_code': 'oauth_app_duplicate_provider',
            'social_app_id': existing_social_app_id,
        },
        status=status.HTTP_409_CONFLICT,
    )


def _generated_social_app_name(provider: str, company: Company) -> str:
    base = f'{provider}-company-{company.id}'
    candidate = base
    suffix = 2
    while SocialApp.objects.filter(name=candidate).exists():
        candidate = f'{base}-{suffix}'
        suffix += 1
    return candidate


def _oauth_social_app_owned_by_company(social_app: SocialApp, company: Company) -> bool:
    """True when settings.created_by_company_id is this company."""
    settings_data = social_app.settings if isinstance(social_app.settings, dict) else {}
    owner_company_id = settings_data.get('created_by_company_id')
    if owner_company_id is None or isinstance(owner_company_id, bool):
        return False
    try:
        return int(owner_company_id) == int(company.id)
    except (TypeError, ValueError):
        return False


def _oauth_social_app_link_block(
    company: Company,
    social_app: SocialApp,
    *,
    exclude_client_pk: int | None = None,
) -> str | None:
    """Shared attach rules for OAuth client create and update.

    Returns ``mapped`` when any CompanyOAuthClient other than ``exclude_client_pk``
    already points at ``social_app``, ``owner`` when ``created_by_company_id`` is not
    ``company``, or None when the link is allowed. Create passes no exclusion. Update
    passes the row being saved so that row's current mapping is not a conflict.
    """
    others = CompanyOAuthClient.objects.filter(social_app=social_app)
    if exclude_client_pk is not None:
        others = others.exclude(pk=exclude_client_pk)
    if others.exists():
        return 'mapped'
    if not _oauth_social_app_owned_by_company(social_app, company):
        return 'owner'
    return None


def _oauth_social_app_link_response(
    company: Company,
    social_app: SocialApp,
    *,
    exclude_client_pk: int | None = None,
) -> Response | None:
    block = _oauth_social_app_link_block(
        company,
        social_app,
        exclude_client_pk=exclude_client_pk,
    )
    if block == 'mapped':
        return Response(
            {'error': 'This SocialApp is already mapped. Create a new OAuth key instead.'},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if block == 'owner':
        return Response(
            {'error': 'This SocialApp cannot be attached to your company.'},
            status=status.HTTP_400_BAD_REQUEST,
        )
    return None


def _oauth_social_app_manage_response(
    company: Company,
    social_app: SocialApp,
    *,
    exclude_client_pk: int | None = None,
) -> Response | None:
    """404 when this company must not read or change the SocialApp.

    Same ownership and cross-company mapping rules as linking a client. A foreign app
    looks like a missing app so the response does not confirm another company's key.
    """
    if _oauth_social_app_link_block(company, social_app, exclude_client_pk=exclude_client_pk) is None:
        return None
    return Response({'error': 'SocialApp not found.'}, status=status.HTTP_404_NOT_FOUND)


def _shellui_access_token_setup_claims(user: User, company: Company) -> dict:
    """Optional new-company setup window for MCP personal UIs (signed on the access token)."""
    from apps.agents.models import Agent

    now = datetime.now(timezone.utc)
    agent = (
        Agent.objects.filter(
            company=company,
            created_by=user,
            setup_company_id=company.id,
            setup_context_expires_at__gt=now,
        )
        .order_by('-setup_context_expires_at')
        .first()
    )
    if agent is None or agent.setup_context_expires_at is None:
        return {}
    return {
        'setup_context_company_id': company.id,
        'setup_expires_at': int(agent.setup_context_expires_at.timestamp()),
    }


def _issue_shellui_tokens(
    user: User,
    company: Company,
    avatar_url: str | None = None,
    *,
    oauth_provider: str | None = None,
    prior_app_metadata: dict | None = None,
    prior_auth_time: int | None = None,
    family_id: uuid.UUID | None = None,
    refresh_lifetime: timedelta | None = None,
    session_max_exp: int | None = None,
    session_kind: str = '',
    session_user_agent: str = '',
    browser_session_key: str = '',
) -> dict:
    _refuse_deleting_company(company)
    refresh = ShellUIRefreshToken.for_user(user)
    if refresh_lifetime is not None:
        refresh.set_exp(lifetime=refresh_lifetime)
    preferences = _user_preferences_payload(user)
    resolved_avatar = _resolve_avatar_url_for_jwt(user, avatar_url)
    user_metadata = {
        'name': user.get_full_name() or user.get_username(),
        'full_name': user.get_full_name() or user.get_username(),
        'avatar_url': resolved_avatar,
        'is_staff': bool(user.is_staff),
        'is_company_owner': _is_user_company_owner(user, company),
        'shelluiPreferences': preferences,
        'groups': _user_group_names(user, company),
    }
    app_meta_base = dict(prior_app_metadata) if isinstance(prior_app_metadata, dict) else {}
    prior_provider = app_meta_base.get('provider') if isinstance(app_meta_base.get('provider'), str) else None
    app_meta_base['provider'] = _resolve_auth_provider_for_jwt(
        user,
        oauth_provider=oauth_provider,
        prior_auth_provider=prior_provider,
    )
    app_metadata = app_meta_base
    access = refresh.access_token
    access['email'] = user.email
    access['company_id'] = company.id
    access['user_metadata'] = user_metadata
    access['app_metadata'] = app_metadata
    # ``sub`` is str(user.pk) on every role. On global the dashboard (saas-service) reads the same
    # subject as the id_token.
    apply_supabase_claims(access, user, KIND_SESSION)
    from apps.federation.session import email_is_verified

    # A resource server may attach existing data to an address only when it was proven.
    # On global the dashboard only lets a verified owner create a company.
    access['email_verified'] = email_is_verified(user)
    refresh['user_metadata'] = user_metadata
    refresh['company_id'] = company.id
    refresh['app_metadata'] = app_metadata
    if session_max_exp is not None:
        refresh['cli_staff_session_exp'] = int(session_max_exp)
    session = register_refresh_session(
        user=user,
        company=company,
        refresh=refresh,
        family_id=family_id,
        kind=session_kind,
        user_agent=session_user_agent,
        browser_session_key=browser_session_key,
    )
    bind_access_session(access=access, session_id=session.id)
    now_ts = int(datetime.now(timezone.utc).timestamp())
    if oauth_provider:
        auth_time = now_ts
    elif prior_auth_time is not None:
        auth_time = int(prior_auth_time)
    else:
        auth_time = now_ts
    access['auth_time'] = auth_time
    refresh['auth_time'] = auth_time
    for key, value in _shellui_access_token_setup_claims(user, company).items():
        access[key] = value
    expires_at = int(access['exp'])
    return {
        'access_token': str(access),
        'refresh_token': str(refresh),
        'token_type': 'bearer',
        'expires_in': max(0, expires_at - now_ts),
        'expires_at': expires_at,
    }


def _issue_personal_access_token(
    user: User,
    company: Company,
    *,
    read_only: bool,
    name: str = '',
    app_id: str | None = None,
) -> tuple[PersonalAccessToken, str]:
    _refuse_deleting_company(company)
    pat_id = uuid.uuid4()
    if app_id:
        # Bound to one app: only that app's backend (for example a Supabase project) accepts it.
        access = ShellUIAppAccessToken.for_user(user)
        access['aud'] = app_audience(app_id)
    else:
        access = ShellUIAccessToken.for_user(user)
    preferences = _user_preferences_payload(user)
    resolved_avatar = _resolve_avatar_url_for_jwt(user, None)
    user_metadata = {
        'name': user.get_full_name() or user.get_username(),
        'full_name': user.get_full_name() or user.get_username(),
        'avatar_url': resolved_avatar,
        'is_staff': bool(user.is_staff),
        'is_company_owner': _is_user_company_owner(user, company),
        'shelluiPreferences': preferences,
        'groups': _user_group_names(user, company),
    }
    access['email'] = user.email
    access['company_id'] = company.id
    access['user_metadata'] = user_metadata
    access['app_metadata'] = {'provider': 'personal_access_token'}
    access['pat_id'] = str(pat_id)
    access['pat_ro'] = bool(read_only)
    apply_supabase_claims(access, user, KIND_PAT)
    access.set_exp(lifetime=settings.PERSONAL_ACCESS_TOKEN_LIFETIME)
    jti = access['jti']
    row = PersonalAccessToken.objects.create(
        id=pat_id,
        company=company,
        user=user,
        jti=jti,
        read_only=read_only,
        name=(name or '')[:200],
        app_id=app_id or None,
    )
    return row, str(access)


def _link_social_account(user: User, profile: OAuthProfile, userinfo: dict) -> None:
    SocialAccount.objects.update_or_create(
        provider=profile.social_provider,
        uid=profile.social_uid,
        defaults={
            'user': user,
            'extra_data': userinfo if isinstance(userinfo, dict) else {},
        },
    )
    if profile.email_verified_for_link:
        from apps.federation.session import remember_verified_email

        remember_verified_email(user, profile.email)


def _public_extra_settings_for_app(app: SocialApp) -> dict:
    entry = resolve_catalog_slug(social_app_catalog_slug(app))
    app_settings = app.settings if isinstance(app.settings, dict) else {}
    secret_fields = {field.name for field in entry.extra_settings_schema if field.secret} if entry else set()
    public: dict = {}
    for key, value in app_settings.items():
        if key in {'catalog_slug', 'tenant'}:
            continue
        if key in secret_fields:
            public[f'{key}_set'] = bool(str(value or '').strip())
        else:
            public[key] = value
    return public


def _build_callback_redirect(redirect_to: str, payload: dict, provider: str) -> str:
    params = {
        'access_token': payload['access_token'],
        'refresh_token': payload['refresh_token'],
        'token_type': payload['token_type'],
        'expires_at': str(payload['expires_at']),
        'expires_in': str(payload['expires_in']),
        'provider': provider,
    }
    return f"{redirect_to}#{urlencode(params)}"


def _build_oauth_login_redirect(
    *,
    user: User,
    company: Company,
    redirect_to: str,
    payload: dict,
    provider: str,
    token_delivery: str,
    code_challenge: str | None = None,
) -> str:
    challenge = (code_challenge or '').strip()
    # Tokens are never put in the URL fragment. ``token_delivery=fragment`` and
    # ``OAUTH_TOKEN_DELIVERY=fragment`` fall back to the one-time code, which
    # needs PKCE. Otherwise fragment delivery would skip the PKCE check (#99).
    del token_delivery
    # http(s) code delivery is bound the same way. Do not issue a code that
    # can be redeemed with only the query string.
    if not challenge:
        return append_oauth_error_params(
            redirect_to,
            'code_challenge is required for this redirect.',
            'pkce_required',
        )
    delivery = create_oauth_session_delivery_code(
        user=user,
        company=company,
        redirect_to=redirect_to,
        token_payload={**payload, 'provider': provider},
        code_challenge=challenge,
    )
    return build_code_redirect_url(redirect_to, delivery.code)


def _provider_display_label(provider: str) -> str:
    labels = {'github': 'GitHub', 'google': 'Google', 'microsoft': 'Microsoft'}
    key = str(provider or '').strip().lower()
    return labels.get(key, key.title() or 'OAuth')


def _build_shellui_authorize_url(
    request,
    *,
    company: Company,
    redirect_to: str,
    provider: str,
    company_oauth_client_id: int | None = None,
    client_timezone: str | None = None,
    client_device_id: str | None = None,
    switch_account: bool = False,
    code_challenge: str | None = None,
) -> str:
    params: dict[str, str] = {
        'provider': str(provider).strip().lower(),
        'company_id': str(company.id),
        'redirect_to': redirect_to,
    }
    challenge = (code_challenge or '').strip()
    if challenge:
        params['code_challenge'] = challenge
        params['code_challenge_method'] = 'S256'
    if company_oauth_client_id is not None:
        params['company_oauth_client_id'] = str(company_oauth_client_id)
    tz = (client_timezone or '').strip()
    if tz:
        params['client_timezone'] = tz[:64]
    dev = (client_device_id or '').strip()
    if dev:
        params['client_device_id'] = dev[:128]
    if switch_account:
        params['switch_account'] = '1'
    path = f"{reverse('shellui-authorize')}?{urlencode(params)}"
    return request.build_absolute_uri(path)


def _oauth_method_choices_for_company(
    request,
    company: Company,
    redirect_to: str,
    *,
    current_provider: str | None = None,
    client_timezone: str | None = None,
    client_device_id: str | None = None,
    switch_account: bool = False,
    code_challenge: str | None = None,
) -> list[dict]:
    current = str(current_provider or '').strip().lower()
    choices: list[dict] = []
    for provider in _enabled_oauth_providers(company):
        choices.append(
            {
                'provider': provider,
                'label': _provider_display_label(provider),
                'url': _build_shellui_authorize_url(
                    request,
                    company=company,
                    redirect_to=redirect_to,
                    provider=provider,
                    client_timezone=client_timezone,
                    client_device_id=client_device_id,
                    switch_account=switch_account and provider == current,
                    code_challenge=code_challenge,
                ),
                'current': provider == current,
            }
        )
    return choices


def _render_oauth_method_select_page(
    request,
    *,
    company: Company,
    redirect_to: str,
    client_timezone: str | None = None,
    client_device_id: str | None = None,
    code_challenge: str | None = None,
):
    methods = _oauth_method_choices_for_company(
        request,
        company,
        redirect_to,
        client_timezone=client_timezone,
        client_device_id=client_device_id,
        code_challenge=code_challenge,
    )
    return render(
        request,
        'authapi/oauth_method_select.html',
        {
            'company_name': company.name,
            'methods': methods,
            'multiple_methods': len(methods) > 1,
        },
    )


def _user_display_initials(user: User, full_name: str = '') -> str:
    name = (full_name or user.get_full_name() or user.email or user.get_username() or '?').strip()
    parts = [p for p in name.split() if p]
    if len(parts) >= 2:
        return f'{parts[0][0]}{parts[-1][0]}'.upper()
    return name[:2].upper() if name else '?'


def _finalize_shellui_oauth_login(
    request,
    *,
    user: User,
    company: Company,
    provider: str,
    redirect_to: str,
    avatar_url: str | None,
    client_tz: str = '',
    client_dev: str | None = None,
    token_delivery: str | None = None,
    code_challenge: str | None = None,
) -> HttpResponse:
    from apps.agents.mcp_signin import finish_mcp_signin, is_mcp_signin_redirect
    from apps.authapi.cli_device import finish_cli_signin, is_cli_signin_redirect

    if is_cli_signin_redirect(redirect_to):
        response = finish_cli_signin(request, user=user, company=company, auth_method=provider)
        if response.status_code in (301, 302):
            auth_metrics.record_successful_login(provider, company_id=company.id)
            record_login_event(
                request=request,
                outcome=LoginOutcome.SUCCESS,
                provider=provider,
                user=user,
                company=company,
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
        return response

    if is_mcp_signin_redirect(redirect_to):
        # MCP connector sign-in: start the identity session, issue no app tokens.
        response = finish_mcp_signin(request, user=user, company=company, method=provider)
        if response.status_code in (301, 302):
            auth_metrics.record_successful_login(provider, company_id=company.id)
            record_login_event(
                request=request,
                outcome=LoginOutcome.SUCCESS,
                provider=provider,
                user=user,
                company=company,
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
        return response
    from apps.authapi.identity_session import establish_identity_session

    if not establish_identity_session(request, user, company=company, method=provider):
        _notify_user_logged_in_for_oauth(request, user)
    from apps.authapi.identity_session import current_browser_session_key

    payload = _issue_shellui_tokens(
        user,
        company=company,
        avatar_url=avatar_url,
        oauth_provider=provider,
        browser_session_key=current_browser_session_key(request),
    )
    auth_metrics.record_successful_login(provider, company_id=company.id)
    record_login_event(
        request=request,
        outcome=LoginOutcome.SUCCESS,
        provider=provider,
        user=user,
        company=company,
        client_timezone=client_tz,
        client_device_id=client_dev,
    )
    delivery_mode = _resolve_token_delivery(request=request, stored=token_delivery)
    location = _build_oauth_login_redirect(
        user=user,
        company=company,
        redirect_to=redirect_to,
        payload=payload,
        provider=provider,
        token_delivery=delivery_mode,
        code_challenge=code_challenge,
    )
    return client_redirect_response(
        request,
        location,
        succeeded=client_redirect_reports_success(location),
    )


def _render_oauth_confirm_page(
    request,
    *,
    user: User,
    company: Company,
    provider: str,
    redirect_to: str,
    avatar_url: str | None,
    company_oauth_client_id: int | None = None,
    client_tz: str = '',
    client_dev: str | None = None,
    error_message: str | None = None,
    token_delivery: str | None = None,
    code_challenge: str | None = None,
):
    confirm_token = build_oauth_confirm_token(
        user_id=user.id,
        company_id=company.id,
        provider=provider,
        redirect_to=redirect_to,
        avatar_url=avatar_url,
        company_oauth_client_id=company_oauth_client_id,
        client_timezone=client_tz or None,
        client_device_id=client_dev,
        token_delivery=token_delivery,
        code_challenge=code_challenge,
    )
    confirm_url = request.build_absolute_uri(reverse('shellui-oauth-confirm'))
    switch_account_url = f'{confirm_url}?{urlencode({"action": "switch", "confirm_token": confirm_token})}'
    display_name = user.get_full_name() or user.email or user.get_username()
    methods = _oauth_method_choices_for_company(
        request,
        company,
        redirect_to,
        current_provider=provider,
        client_timezone=client_tz or None,
        client_device_id=client_dev,
        code_challenge=code_challenge,
    )
    return render(
        request,
        'authapi/oauth_confirm.html',
        {
            'company_name': company.name,
            'display_name': display_name,
            'email': user.email or '',
            'avatar_url': avatar_url or '',
            'initials': _user_display_initials(user, display_name),
            'provider': provider,
            'provider_label': _provider_display_label(provider),
            'confirm_token': confirm_token,
            'confirm_url': confirm_url,
            'switch_account_url': switch_account_url,
            'methods': methods,
            'error_message': error_message,
        },
    )


_OAUTH_SIGNIN_FAILED_DETAIL = 'OAuth sign-in failed. Try again or contact your administrator.'
_OAUTH_SIGNIN_FAILED_REASON = 'oauth_signin_failed'


def _company_for_signin_error(request, company: Company | None) -> Company | None:
    """Company already loaded, or the company_id on a browser sign-in URL."""
    if company is not None:
        return company
    raw = request.GET.get('company_id')
    if raw in (None, '') and hasattr(request, 'POST'):
        raw = request.POST.get('company_id')
    if raw in (None, ''):
        return None
    try:
        return Company.objects.filter(pk=int(raw)).first()
    except (TypeError, ValueError):
        return None


def _shellui_oauth_bounce_or_json(
    request,
    *,
    message: str,
    status_code: int = status.HTTP_400_BAD_REQUEST,
    error_code: str = 'oauth_authorize_failed',
    redirect_to_raw: str | None = None,
    company: Company | None = None,
):
    """
    Loopback targets bounce back to the shell. A browser gets an HTML error page.
    API clients (Accept: application/json) still get JSON. The page has a desktop
    return link only when the redirect scheme is registered for the company.
    """
    raw = redirect_to_raw if redirect_to_raw is not None else request.GET.get('redirect_to')
    bounce = loopback_client_bounce_url_for_oauth_error(
        request,
        raw,
        message,
        error_code=error_code,
    )
    if bounce:
        return HttpResponseRedirect(bounce)
    return signin_error_response(
        request,
        message=message,
        error_code=error_code,
        status_code=status_code,
        company=_company_for_signin_error(request, company),
        redirect_to=raw,
    )


def _join_denied_response(
    *,
    decision,
    redirect_to: str | None = None,
    request=None,
):
    """Return a browser redirect (when possible) or JSON 403 for blocked company joins."""
    code = decision.error_code or 'access_pending'
    message = decision.message or 'Access denied.'
    if redirect_to:
        location = append_oauth_error_params(redirect_to, message, code)
        if request is not None:
            return client_redirect_response(request, location, succeeded=False)
        return HttpResponseRedirect(location)
    return JsonResponse({'error': message, 'error_code': code}, status=status.HTTP_403_FORBIDDEN)


def _authenticate_bearer_user(request):
    user = getattr(request, 'user', None)
    if user is not None and user.is_authenticated:
        return user
    auth = ShellUIJWTAuthentication()
    try:
        result = auth.authenticate(request)
    except (InvalidToken, TokenError):
        return None
    if not result:
        return None
    user, _ = result
    return user


def _jwt_bearer_company_id(request) -> int | None:
    """`company_id` from validated JWT access token, or None if missing/invalid."""
    request_auth_token = getattr(request, 'auth', None)
    token_company_id = (
        request_auth_token.get('company_id')
        if request_auth_token is not None and hasattr(request_auth_token, 'get')
        else None
    )
    if token_company_id is None:
        auth = ShellUIJWTAuthentication()
        try:
            authenticated = auth.authenticate(request)
        except (InvalidToken, TokenError):
            return None
        if authenticated:
            _user, token = authenticated
            token_company_id = token.get('company_id') if hasattr(token, 'get') else None
    if token_company_id is None:
        return None
    try:
        return int(token_company_id)
    except (TypeError, ValueError):
        return None


def _required_company_from_request(request, user: User | None = None) -> tuple[Company | None, Response | None]:
    raw_candidate = request.GET.get('company_id')
    if raw_candidate is None and hasattr(request, 'data'):
        body = request.data
        if isinstance(body, dict):
            raw_candidate = body.get('company_id')
    raw = str(raw_candidate).strip() if raw_candidate not in (None, '') else ''
    token_company_id = _jwt_bearer_company_id(request)

    company_id: int | None = None
    if raw:
        try:
            company_id = int(raw)
        except (TypeError, ValueError):
            return None, Response({'error': 'Invalid company_id parameter.'}, status=status.HTTP_400_BAD_REQUEST)
    elif token_company_id is not None:
        company_id = token_company_id
    else:
        return None, Response({'error': 'Missing company_id parameter.'}, status=status.HTTP_400_BAD_REQUEST)

    if raw and token_company_id is not None and token_company_id != company_id:
        return None, Response(
            {'error': 'Requested company_id does not match token company_id.'},
            status=status.HTTP_403_FORBIDDEN,
        )

    try:
        company = Company.objects.get(pk=company_id)
    except Company.DoesNotExist:
        return None, Response({'error': 'Company not found.'}, status=status.HTTP_404_NOT_FOUND)

    if user is not None:
        from apps.agents.mcp_signin import is_company_member

        # A disabled membership is refused, including for an owner.
        # An owner with no membership row is still accepted.
        if not is_company_member(company, user):
            return None, Response({'error': 'Forbidden for this company.'}, status=status.HTTP_403_FORBIDDEN)
    return company, None


def _token_claim_int(token, key: str) -> int | None:
    if token is None or not hasattr(token, 'get'):
        return None
    raw = token.get(key)
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _required_company_for_token_refresh(
    request,
    *,
    refresh,
    user: User,
) -> tuple[Company | None, Response | None]:
    """Resolve company for refresh grant from body/query, refresh JWT, or optional access JWT."""
    raw_candidate = request.GET.get('company_id')
    if raw_candidate is None and hasattr(request, 'data'):
        raw_candidate = request.data.get('company_id')
    raw = str(raw_candidate).strip() if raw_candidate not in (None, '') else ''
    refresh_company_id = _token_claim_int(refresh, 'company_id')
    access_company_id = _jwt_bearer_company_id(request)

    company_id: int | None = None
    if raw:
        try:
            company_id = int(raw)
        except (TypeError, ValueError):
            return None, Response({'error': 'Invalid company_id parameter.'}, status=status.HTTP_400_BAD_REQUEST)
        if refresh_company_id is not None and company_id != refresh_company_id:
            return None, Response(
                {'error': 'Requested company_id does not match refresh token company_id.'},
                status=status.HTTP_403_FORBIDDEN,
            )
        if access_company_id is not None and company_id != access_company_id:
            return None, Response(
                {'error': 'Requested company_id does not match token company_id.'},
                status=status.HTTP_403_FORBIDDEN,
            )
    elif refresh_company_id is not None:
        company_id = refresh_company_id
    elif access_company_id is not None:
        company_id = access_company_id
    else:
        return None, Response({'error': 'Missing company_id parameter.'}, status=status.HTTP_400_BAD_REQUEST)

    try:
        company = Company.objects.get(pk=company_id)
    except Company.DoesNotExist:
        return None, Response({'error': 'Company not found.'}, status=status.HTTP_404_NOT_FOUND)

    if not company.members.filter(pk=user.pk).exists():
        return None, Response({'error': 'Forbidden for this company.'}, status=status.HTTP_403_FORBIDDEN)
    return company, None


def _require_staff_or_company_owner(request):
    """
    Staff, or a user in ``company.owners`` for the token company.
    Used for company-scoped admin APIs so operators without Django ``is_staff`` can use the admin SPA.
    """
    user = _authenticate_bearer_user(request)
    if not user:
        return None, None, Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
    company, cerr = _required_company_from_request(request, user=user)
    if cerr:
        return None, None, cerr
    if user.is_staff:
        return user, company, None
    if not _is_user_company_owner(user, company):
        return None, None, Response({'error': 'Forbidden'}, status=status.HTTP_403_FORBIDDEN)
    if not is_company_access_enabled(company, user):
        return None, None, Response(
            {'error': 'Company access is disabled for this user.'},
            status=status.HTTP_403_FORBIDDEN,
        )
    return user, company, None


def _require_enabled_company_member(request):
    """
    Authenticated staff or company owner with enabled membership for the JWT company.
    Used when hosting-service forwards the caller's JWT to sync hosting OAuth redirects.
    """
    user = _authenticate_bearer_user(request)
    if not user:
        return None, None, Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
    company, cerr = _company_from_bearer_token_only(request, user)
    if cerr:
        return None, None, cerr
    if user.is_staff:
        return user, company, None
    if not company.members.filter(pk=user.pk).exists():
        return None, None, Response({'error': 'Forbidden'}, status=status.HTTP_403_FORBIDDEN)
    if not is_company_access_enabled(company, user):
        return None, None, Response(
            {'error': 'Company access is disabled for this user.'},
            status=status.HTTP_403_FORBIDDEN,
        )
    if not _is_user_company_owner(user, company):
        return None, None, Response({'error': 'Forbidden'}, status=status.HTTP_403_FORBIDDEN)
    return user, company, None


def _company_from_bearer_token_only(request, user: User) -> tuple[Company | None, Response | None]:
    """Resolve company from JWT/PAT ``company_id`` only (no ``company_id`` query override)."""
    if (request.GET.get('company_id') or '').strip():
        return None, Response(
            {
                'error': 'Remove company_id from the query string; company scope comes from the access token only.',
            },
            status=status.HTTP_400_BAD_REQUEST,
        )
    token_company_id = _jwt_bearer_company_id(request)
    if token_company_id is None:
        return None, Response(
            {'error': 'Missing company_id in access token.'},
            status=status.HTTP_400_BAD_REQUEST,
        )
    try:
        company = Company.objects.get(pk=token_company_id)
    except Company.DoesNotExist:
        return None, Response({'error': 'Company not found.'}, status=status.HTTP_404_NOT_FOUND)
    if not company.members.filter(pk=user.pk).exists():
        return None, Response({'error': 'Forbidden for this company.'}, status=status.HTTP_403_FORBIDDEN)
    return company, None


def _require_authenticated_company_member(request):
    """Current user must belong to the company implied by JWT ``company_id`` (or explicit ``company_id``)."""
    user = _authenticate_bearer_user(request)
    if not user:
        return None, None, Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
    company, cerr = _required_company_from_request(request, user=user)
    if cerr:
        return None, None, cerr
    return user, company, None


def _scim_base_url_for_company(request, company: Company) -> str:
    from apps.scim.routing import scim_path_prefix_for_company

    return request.build_absolute_uri(scim_path_prefix_for_company(company))


def _active_scim_token_count(company: Company) -> int:
    return CompanyScimToken.objects.filter(company=company, revoked_at__isnull=True).count()


def _login_lockout_response(
    company: Company,
    *,
    enable_magic_link: bool | None = None,
    removed_client_ids: tuple[int, ...] = (),
) -> Response | None:
    """
    Refuse a change that would leave the company with no sign-in method at all.

    Only the company magic-link flag counts, not the deployment kill switch, which is an
    operator decision.
    """
    magic_on = company.enable_magic_link if enable_magic_link is None else enable_magic_link
    if magic_on:
        return None
    if any(row.pk not in removed_client_ids for row in _company_oauth_clients(company)):
        return None
    return Response(
        {
            'error': (
                'Keep at least one sign-in method for this company. '
                'Enable magic link or another provider first.'
            ),
            'error_code': 'login_method_required',
        },
        status=status.HTTP_400_BAD_REQUEST,
    )


def _auth_methods_admin_payload(company: Company) -> dict:
    from apps.authapi.magic_link import magic_link_enabled_for_company, magic_link_globally_enabled

    providers = _enabled_oauth_providers(company)
    company_magic = bool(getattr(company, 'enable_magic_link', True))
    effective_magic = magic_link_enabled_for_company(company)
    oauth_on = bool(providers)
    methods: list[str] = []
    if effective_magic:
        methods.append('magic_link')
    if oauth_on:
        methods.append('oauth')
    return {
        'enable_magic_link': company_magic,
        'magic_link_effective': effective_magic,
        'magic_link_globally_enabled': magic_link_globally_enabled(),
        'enable_oauth': oauth_on,
        'oauth_providers': providers,
        'methods': methods,
    }


def _scim_status_payload(request, company: Company) -> dict:
    active_count = _active_scim_token_count(company)
    configured = active_count > 0
    return {
        'enabled': bool(getattr(settings, 'SCIM_ENABLED', True)),
        'base_url': _scim_base_url_for_company(request, company),
        'configured': configured,
        'active_token_count': active_count,
        'directory_read_only': False,
        'scim_groups_read_only': configured,
        'last_provisioning_error': last_provisioning_error_payload(company),
        'recent_provisioning_events': recent_provisioning_events_payload(company),
    }


def _scim_token_row(row: CompanyScimToken, *, include_token: str | None = None) -> dict:
    payload = {
        'id': str(row.id),
        'name': row.name or '',
        'token_prefix': row.token_prefix,
        'created_at': row.created_at,
        'revoked_at': row.revoked_at,
        'last_used_at': row.last_used_at,
        'is_active': row.revoked_at is None,
    }
    if include_token:
        payload['token'] = include_token
    return payload


def _personal_access_token_row(t: PersonalAccessToken, *, include_access_token: str | None = None) -> dict:
    row = {
        'id': str(t.id),
        'user_id': t.user_id,
        'read_only': t.read_only,
        'name': t.name or '',
        'app_id': t.app_id,
        'created_at': t.created_at,
        'last_used_at': t.last_used_at,
        'revoked_at': t.revoked_at,
    }
    if include_access_token:
        row['access_token'] = include_access_token
    return row


def _admin_user_payload(user: User, company: Company) -> dict:
    cache_key = f"shellui:user_metadata:{user.id}"
    user_metadata = cache.get(cache_key) or {
        'name': user.get_full_name() or user.get_username(),
        'full_name': user.get_full_name() or user.get_username(),
        'avatar_url': None,
        'is_staff': bool(user.is_staff),
    }
    user_metadata['is_staff'] = bool(user.is_staff)
    user_metadata['is_company_owner'] = _is_user_company_owner(user, company)
    user_metadata['is_company_admin'] = False
    user_metadata['shelluiPreferences'] = _user_preferences_payload(user)
    group_rows = _admin_user_group_rows(user, company)
    user_metadata['groups'] = [row['display_name'] for row in group_rows]
    user_metadata['last_seen_at'] = _last_seen_at_for_user(user)
    _enrich_user_metadata_avatar(user, user_metadata)
    # `is_active` here means company membership access for this tenant (not User.is_active).
    return {
        'id': user.id,
        'email': user.email,
        'username': user.username,
        'first_name': user.first_name or '',
        'last_name': user.last_name or '',
        'is_staff': user.is_staff,
        'is_company_owner': _is_user_company_owner(user, company),
        'is_active': is_company_access_enabled(company, user),
        'groups': group_rows,
        'user_metadata': user_metadata,
    }


@extend_schema_view(
    get=extend_schema(
        tags=['auth-social'],
        summary='Get social provider authorize URL',
        description='Generate an OAuth2 authorize URL for GitHub, Google, or Microsoft.',
        auth=[],
        responses={200: OpenApiResponse(description='Authorization URL generated')},
    )
)
@rate_limit('oauth')
class SocialAuthorizeView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, provider: str):
        company, company_err = _required_company_from_request(request)
        if company_err:
            return company_err
        company_oauth_client_id = _parse_company_oauth_client_id(request.GET.get('company_oauth_client_id'))
        _, oauth_client_err = _get_company_oauth_client(company, provider, company_oauth_client_id)
        if oauth_client_err:
            return Response({'error': oauth_client_err}, status=status.HTTP_400_BAD_REQUEST)
        serializer = ProviderAuthorizeSerializer(data=request.query_params)
        serializer.is_valid(raise_exception=True)
        redirect_uri, rerr = validate_redirect_uri_for_company(
            company=company,
            request=request,
            redirect_uri_raw=serializer.validated_data['redirect_uri'],
        )
        if rerr or not redirect_uri:
            return Response({'error': rerr or 'Invalid redirect_uri.'}, status=status.HTTP_400_BAD_REQUEST)
        try:
            code_challenge = parse_client_pkce(
                request.GET.get('code_challenge'),
                request.GET.get('code_challenge_method'),
                required=is_custom_scheme_redirect(redirect_uri),
            )
        except PkceError as exc:
            return Response({'error': exc.message, 'error_code': exc.error_code}, status=status.HTTP_400_BAD_REQUEST)
        state, state_nonce = build_oauth_state(
            provider=provider,
            redirect_to=redirect_uri,
            company_id=company.id,
            company_oauth_client_id=company_oauth_client_id,
            code_challenge=code_challenge or None,
        )
        try:
            authorize_url = build_authorize_url(
                provider=provider,
                redirect_uri=redirect_uri,
                state=state,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                oauth_nonce=state_nonce,
            )
        except ShelluiOAuthError as exc:
            return Response({'error': exc.message, 'error_code': exc.code}, status=exc.status_code)
        response = Response({'provider': provider, 'authorize_url': authorize_url})
        cookie = oauth_state_nonce_cookie_value(state_nonce)
        response.set_cookie(
            cookie['key'],
            cookie['value'],
            max_age=cookie['max_age'],
            httponly=cookie['httponly'],
            samesite=cookie['samesite'],
            secure=cookie['secure'],
        )
        return response


@extend_schema_view(
    post=extend_schema(
        tags=['auth-social'],
        summary='Login with social provider',
        description='Exchange OAuth code and return JWT tokens plus user profile.',
        auth=[],
        request=ProviderCallbackSerializer,
        responses={200: OpenApiResponse(description='Authenticated successfully')},
    )
)
@rate_limit('oauth')
class SocialLoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request, provider: str):
        company, company_err = _required_company_from_request(request)
        if company_err:
            return company_err
        company_oauth_client_id = _parse_company_oauth_client_id(
            request.data.get('company_oauth_client_id') or request.GET.get('company_oauth_client_id')
        )
        _, oauth_client_err = _get_company_oauth_client(company, provider, company_oauth_client_id)
        if oauth_client_err:
            return Response({'error': oauth_client_err}, status=status.HTTP_400_BAD_REQUEST)
        serializer = ProviderCallbackSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        redirect_uri, rerr = validate_redirect_uri_for_company(
            company=company,
            request=request,
            redirect_uri_raw=serializer.validated_data['redirect_uri'],
        )
        if rerr or not redirect_uri:
            return Response({'error': rerr or 'Invalid redirect_uri.'}, status=status.HTTP_400_BAD_REQUEST)
        pkce_err = presented_pkce_error(
            request.data,
            required=is_custom_scheme_redirect(redirect_uri),
        )
        if pkce_err:
            return Response({'error': pkce_err[0], 'error_code': pkce_err[1]}, status=status.HTTP_400_BAD_REQUEST)

        client_tz = serializer.validated_data.get('client_timezone') or ''
        client_dev = serializer.validated_data.get('client_device_id') or None
        try:
            token_bundle = exchange_code_for_token(
                provider=provider,
                code=serializer.validated_data['code'],
                redirect_uri=redirect_uri,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
            )
            id_claims = _login_id_token_claims(
                provider=provider,
                token_bundle=token_bundle,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
            )
            if id_claims is None:
                return _oauth_id_token_invalid_response(
                    request=request,
                    provider=provider,
                    company=company,
                    client_tz=client_tz,
                    client_dev=client_dev,
                )
            userinfo = fetch_provider_userinfo(
                provider,
                token_bundle.access_token,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                redirect_uri=redirect_uri,
                id_token=token_bundle.id_token,
            )
            user, created, profile, resolve_err, resolve_code = _resolve_oauth_login_user(
                provider=provider,
                company=company,
                userinfo=userinfo,
                token_bundle=token_bundle,
                company_oauth_client_id=company_oauth_client_id,
                id_token_claims=id_claims,
            )
            if resolve_err or profile is None or user is None:
                record_login_event(
                    request=request,
                    outcome=LoginOutcome.FAILURE,
                    provider=provider,
                    user=None,
                    company=company,
                    failure_reason=resolve_err or 'oauth_user_resolution_failed',
                    client_timezone=client_tz,
                    client_device_id=client_dev,
                )
                body = {'detail': resolve_err or 'Could not resolve OAuth account.'}
                if resolve_code:
                    body['error_code'] = resolve_code
                return Response(body, status=status.HTTP_400_BAD_REQUEST)
            avatar_url = profile.avatar_url
            email = profile.email
        except ShelluiOAuthError as exc:
            return _oauth_provider_error_response(
                request=request,
                exc=exc,
                provider=provider,
                company=company,
                client_tz=client_tz,
                client_dev=client_dev,
            )
        except Exception:
            record_login_event(
                request=request,
                outcome=LoginOutcome.FAILURE,
                provider=provider,
                user=None,
                company=company,
                failure_reason=_OAUTH_SIGNIN_FAILED_REASON,
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
            return Response(
                {'detail': _OAUTH_SIGNIN_FAILED_DETAIL, 'error_code': 'token_exchange_failed'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        emit_oauth_user_created_if_new(company, user, created=created, oauth_provider=provider)
        join_email = email if profile.email_verified_for_link else None
        join = apply_company_join(company, user, email=join_email)
        _link_social_account(user=user, profile=profile, userinfo=userinfo)

        cache.set(
            f"shellui:user_metadata:{user.id}",
            {
                'name': user.get_full_name() or user.get_username(),
                'full_name': user.get_full_name() or user.get_username(),
                'avatar_url': avatar_url,
            },
            timeout=60 * 60 * 24 * 30,
        )

        if not join.allowed:
            record_login_event(
                request=request,
                outcome=LoginOutcome.FAILURE,
                provider=provider,
                user=user,
                company=company,
                failure_reason=join.error_code or 'access_denied',
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
            return _join_denied_response(decision=join)

        _notify_user_logged_in_for_oauth(request, user)
        auth_metrics.record_successful_login(provider, company_id=company.id)
        record_login_event(
            request=request,
            outcome=LoginOutcome.SUCCESS,
            provider=provider,
            user=user,
            company=company,
            client_timezone=client_tz,
            client_device_id=client_dev,
        )
        token_payload = _issue_tokens(user, company=company)
        return Response(token_payload, status=status.HTTP_200_OK)


@extend_schema_view(
    get=extend_schema(
        tags=['auth-session'],
        summary='Get Shellui auth capabilities',
        description=(
            'Return authentication capabilities for the Shellui client, including enabled OAuth '
            'providers, feature flags used by the login UI, and logout_url for the identity browser session.'
        ),
        auth=[],
        parameters=[
            OpenApiParameter(
                name='company_id',
                type=int,
                location=OpenApiParameter.QUERY,
                required=False,
                description='Company id used to resolve enabled OAuth clients/settings. Optional when JWT includes company_id.',
            ),
        ],
        responses={
            200: OpenApiResponse(
                description='Capabilities payload with methods, oauthProviders, and feature flags',
            ),
        },
    ),
)
@rate_limit('auth_settings')
class ShellUIAuthSettingsView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        company, company_err = _required_company_from_request(request)
        if company_err:
            return company_err
        from apps.authapi.identity_session import identity_logout_url
        from apps.authapi.magic_link import magic_link_enabled_for_company

        clients = _company_oauth_clients(company)
        providers = sorted({str(row.social_app.provider).lower() for row in clients})
        magic_on = magic_link_enabled_for_company(company)
        methods: list[str] = []
        if magic_on:
            methods.append('magic_link')
        if providers:
            methods.append('oauth')
        payload = {
            'methods': methods,
            'oauthProviders': providers,
            'enable_oauth': bool(providers),
            'enable_magic_link': magic_on,
            'logout_url': identity_logout_url(request),
        }
        actor = _authenticate_bearer_user(request)
        if actor is not None and company.members.filter(pk=actor.pk).exists():
            payload['oauthClients'] = [
                {
                    'id': row.id,
                    'provider': row.social_app.provider,
                    'label': row.social_app.name,
                }
                for row in clients
            ]
            payload['external'] = {provider: True for provider in providers}
        return Response(payload)


@extend_schema_view(
    get=extend_schema(
        tags=['auth-social'],
        summary='Start OAuth authorization redirect',
        description=(
            'Validate the selected provider and redirect the browser to the provider authorization page. '
            'Use this endpoint for browser-based login.'
        ),
        auth=[],
        parameters=[
            OpenApiParameter(
                name='provider',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description=(
                    'OAuth provider slug (github, google, or microsoft). '
                    'When omitted, shows a sign-in method picker for the company.'
                ),
            ),
            OpenApiParameter(
                name='redirect_to',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description='Frontend callback URL. Defaults to /login/callback on current host.',
            ),
            OpenApiParameter(
                name='client_timezone',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description=(
                    'Optional IANA timezone from the browser (e.g. Europe/Paris), e.g. from '
                    'Intl.DateTimeFormat().resolvedOptions().timeZone. Stored as a coarse hint only.'
                ),
            ),
            OpenApiParameter(
                name='client_device_id',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description=(
                    'Optional first-party device id (e.g. UUID in localStorage). Sent only as hashed value.'
                ),
            ),
        ],
        responses={
            200: OpenApiResponse(description='Sign-in method picker HTML (when provider is omitted)'),
            302: OpenApiResponse(description='Redirect to provider authorize URL'),
            400: OpenApiResponse(description='Missing redirect_to or provider not enabled'),
            500: OpenApiResponse(description='Provider is enabled but missing OAuth credentials'),
        },
    ),
)
@rate_limit('oauth')
class ShellUIAuthorizeView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        company, company_err = _required_company_from_request(request)
        if company_err:
            msg = 'Invalid request.'
            data = getattr(company_err, 'data', None)
            if isinstance(data, dict):
                msg = str(data.get('error') or msg)
            bounced = _shellui_oauth_bounce_or_json(
                request,
                message=msg,
                status_code=getattr(company_err, 'status_code', status.HTTP_400_BAD_REQUEST)
                or status.HTTP_400_BAD_REQUEST,
                error_code='authorize_company',
            )
            if isinstance(bounced, HttpResponseRedirect) or request_wants_html(request):
                return bounced
            return company_err
        provider = request.GET.get('provider', '').strip().lower()
        company_oauth_client_id = _parse_company_oauth_client_id(request.GET.get('company_oauth_client_id'))
        client_tz = request.GET.get('client_timezone', '')
        client_dev = request.GET.get('client_device_id', '') or None
        redirect_to, rerr = validate_redirect_to_for_company(
            company=company,
            request=request,
            redirect_to_raw=request.GET.get('redirect_to'),
        )
        if rerr or not redirect_to:
            return _shellui_oauth_bounce_or_json(
                request,
                message=rerr or 'Invalid redirect.',
                error_code=client_redirect_error_code(rerr),
                company=company,
            )
        try:
            code_challenge = parse_client_pkce(
                request.GET.get('code_challenge'),
                request.GET.get('code_challenge_method'),
                required=True,
            )
        except PkceError as exc:
            return _shellui_oauth_bounce_or_json(
                request,
                message=exc.message,
                error_code=exc.error_code,
                redirect_to_raw=redirect_to,
            )
        if not provider:
            if not _enabled_oauth_providers(company):
                return _shellui_oauth_bounce_or_json(
                    request,
                    message='No OAuth providers are configured for this company.',
                    error_code='provider_disabled',
                    redirect_to_raw=redirect_to,
                )
            return _render_oauth_method_select_page(
                request,
                company=company,
                redirect_to=redirect_to,
                client_timezone=client_tz or None,
                client_device_id=client_dev,
                code_challenge=code_challenge or None,
            )
        if provider not in _enabled_oauth_providers(company):
            return _shellui_oauth_bounce_or_json(
                request,
                message=f"Provider '{provider}' is not enabled.",
                error_code='provider_disabled',
            )
        _row, oauth_client_err = _get_company_oauth_client(company, provider, company_oauth_client_id)
        if oauth_client_err:
            return _shellui_oauth_bounce_or_json(
                request,
                message=oauth_client_err,
                error_code='oauth_client_unavailable',
            )
        cfg = get_provider_config(
            provider,
            company_id=company.id,
            company_oauth_client_id=company_oauth_client_id,
        )
        entry_for_cfg = resolve_catalog_slug(provider)
        needs_secret = entry_for_cfg is None or entry_for_cfg.allauth_id != 'saml'
        if not str(cfg.client_id).strip() or (needs_secret and not str(cfg.client_secret).strip()):
            return _shellui_oauth_bounce_or_json(
                request,
                message=(
                    f"Provider '{provider}' is missing OAuth credentials for this company. "
                    'Configure a company OAuth client in Django admin or the Shellui admin API.'
                ),
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                error_code='provider_oauth_misconfigured',
            )
        switch_account = str(request.GET.get('switch_account', '')).strip().lower() in ('1', 'true', 'yes')
        token_delivery = _resolve_token_delivery(request=request)
        state, state_nonce = build_oauth_state(
            provider=provider,
            redirect_to=redirect_to,
            company_id=company.id,
            company_oauth_client_id=company_oauth_client_id,
            client_timezone=client_tz or None,
            client_device_id=client_dev,
            token_delivery=token_delivery,
            code_challenge=code_challenge or None,
        )
        resolved_oauth = resolve_oauth_client(
            provider,
            company_id=company.id,
            company_oauth_client_id=company_oauth_client_id,
        )
        social_app = get_social_app_for_client(resolved_oauth)
        pkce_params, pkce_verifier = split_pkce_authorize_params(request, social_app)
        if pkce_verifier:
            stash_oauth_pkce_verifier(state_nonce, pkce_verifier)
        try:
            authorize_url = build_authorize_url(
                provider=provider,
                redirect_uri=oauth_provider_redirect_uri(request),
                state=state,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                switch_account=switch_account,
                pkce_params=pkce_params if pkce_verifier else None,
                oauth_nonce=state_nonce,
            )
        except ShelluiOAuthError as exc:
            return _shellui_oauth_bounce_or_json(
                request,
                message=exc.message,
                status_code=exc.status_code,
                error_code=exc.code,
                redirect_to_raw=redirect_to,
            )
        response = HttpResponseRedirect(authorize_url)
        cookie = oauth_state_nonce_cookie_value(state_nonce)
        response.set_cookie(
            cookie['key'],
            cookie['value'],
            max_age=cookie['max_age'],
            httponly=cookie['httponly'],
            samesite=cookie['samesite'],
            secure=cookie['secure'],
        )
        return response


@extend_schema_view(
    get=extend_schema(
        tags=['auth-social'],
        summary='Handle OAuth callback and issue Shellui tokens',
        description=(
            'Consume provider callback (code + signed state), exchange code for provider token, '
            'resolve user profile, and redirect to redirect_to with Shellui tokens in the URL hash.'
        ),
        auth=[],
        parameters=[
            OpenApiParameter(
                name='code',
                type=str,
                location=OpenApiParameter.QUERY,
                required=True,
                description='Authorization code returned by OAuth provider.',
            ),
            OpenApiParameter(
                name='state',
                type=str,
                location=OpenApiParameter.QUERY,
                required=True,
                description='Signed state issued by /api/v1/authorize.',
            ),
        ],
        responses={
            302: OpenApiResponse(description='Redirect to frontend with auth payload in URL fragment'),
            400: OpenApiResponse(description='Missing/invalid callback parameters or provider exchange failure'),
        },
    ),
)
@method_decorator(csrf_exempt, name='dispatch')
@rate_limit('oauth')
class ShellUIOAuthCallbackView(APIView):
    permission_classes = [AllowAny]
    serializer_class = ShellUIOpenAPISerializer

    def post(self, request):
        """Apple Sign in with form_post: verify POST, bridge via single-use cookie, 303 to GET."""
        import secrets

        from apps.authapi.oauth_id_token import verify_apple_id_token_for_bridge
        from apps.authapi.oauth import get_social_app_for_client, resolve_oauth_client

        code = (request.POST.get('code') or '').strip()
        state_raw = (request.POST.get('state') or '').strip()
        payload, state_err = parse_oauth_state(state_raw)
        if state_err or not payload:
            return _shellui_oauth_bounce_or_json(
                request,
                message=state_err or 'Invalid OAuth state.',
                error_code='invalid_oauth_state',
                redirect_to_raw=None,
            )
        if str(payload.get('provider') or '').strip().lower() != 'apple':
            return _shellui_oauth_bounce_or_json(
                request,
                message='OAuth callback POST is only supported for Apple.',
                error_code='invalid_oauth_callback_method',
                redirect_to_raw=payload.get('redirect_to'),
            )
        try:
            resolved = resolve_oauth_client(
                'apple',
                company_id=int(payload['company_id']),
                company_oauth_client_id=payload.get('company_oauth_client_id'),
            )
            social_app = get_social_app_for_client(resolved)
        except Exception:
            return _shellui_oauth_bounce_or_json(
                request,
                message='Apple OAuth client is not configured for this company.',
                error_code='oauth_client_unavailable',
                redirect_to_raw=payload.get('redirect_to'),
            )
        bridge_payload: dict = {}
        raw_id_token = (request.POST.get('id_token') or '').strip()
        if raw_id_token:
            try:
                verify_apple_id_token_for_bridge(
                    request,
                    social_app=social_app,
                    id_token=raw_id_token,
                    expected_nonce=str(payload.get('nonce') or ''),
                )
            except Exception:
                return _shellui_oauth_bounce_or_json(
                    request,
                    message=_OAUTH_SIGNIN_FAILED_DETAIL,
                    error_code='invalid_oauth_state',
                    redirect_to_raw=payload.get('redirect_to'),
                )
            bridge_payload['user'] = (request.POST.get('user') or '').strip()
        if not consume_apple_form_post_state_once(state_raw):
            return _shellui_oauth_bounce_or_json(
                request,
                message='OAuth state already used.',
                error_code='invalid_oauth_state',
                redirect_to_raw=payload.get('redirect_to'),
            )
        bridge_token = secrets.token_urlsafe(32)
        stash_apple_oauth_bridge_payload(bridge_token, bridge_payload)
        query = urlencode({'code': code, 'state': state_raw})
        redirect_url = f'{request.build_absolute_uri(request.path)}?{query}'
        response = HttpResponseRedirect(redirect_url, status=303)
        cookie = apple_oauth_bridge_cookie_value(bridge_token)
        response.set_cookie(
            cookie['key'],
            cookie['value'],
            max_age=cookie['max_age'],
            httponly=cookie['httponly'],
            samesite=cookie['samesite'],
            secure=cookie['secure'],
        )
        return response

    def get(self, request):
        code = request.GET.get('code', '').strip()
        state_raw = request.GET.get('state')
        state_payload, state_err = verify_oauth_state_request(state_raw, request)
        if state_err or not state_payload:
            return _shellui_oauth_bounce_or_json(
                request,
                message=state_err or 'Invalid OAuth state.',
                error_code='invalid_oauth_state',
                redirect_to_raw=None,
            )
        provider = state_payload['provider']
        redirect_to_raw = state_payload['redirect_to']
        company_oauth_client_id = state_payload.get('company_oauth_client_id')
        client_tz = state_payload.get('client_timezone') or ''
        client_dev = state_payload.get('client_device_id') or None

        try:
            company = Company.objects.get(pk=int(state_payload['company_id']))
        except (Company.DoesNotExist, TypeError, ValueError):
            return _shellui_oauth_bounce_or_json(
                request,
                message='Company not found.',
                error_code='callback_company',
                redirect_to_raw=redirect_to_raw,
            )
        redirect_to, rerr = validate_redirect_to_for_company(
            company=company,
            request=request,
            redirect_to_raw=redirect_to_raw,
        )
        if rerr or not redirect_to:
            return _shellui_oauth_bounce_or_json(
                request,
                message=rerr or 'Invalid redirect.',
                error_code=client_redirect_error_code(rerr),
                redirect_to_raw=redirect_to_raw,
                company=company,
            )
        if not code:
            return _shellui_oauth_bounce_or_json(
                request,
                message='Missing authorization code.',
                error_code='missing_code',
                redirect_to_raw=redirect_to,
                company=company,
            )
        if provider not in _enabled_oauth_providers(company):
            return _shellui_oauth_bounce_or_json(
                request,
                message=f"Provider '{provider}' is not enabled.",
                error_code='provider_disabled',
                redirect_to_raw=redirect_to,
                company=company,
            )
        _row, oauth_client_err = _get_company_oauth_client(company, provider, company_oauth_client_id)
        if oauth_client_err:
            return _shellui_oauth_bounce_or_json(
                request,
                message=oauth_client_err,
                error_code='oauth_client_unavailable',
                redirect_to_raw=redirect_to,
                company=company,
            )
        callback_url = oauth_provider_redirect_uri(request)
        from .oauth_state import OAUTH_APPLE_BRIDGE_COOKIE

        bridge_token = (request.COOKIES.get(OAUTH_APPLE_BRIDGE_COOKIE) or '').strip()
        apple_post = consume_apple_oauth_bridge_payload(bridge_token) if bridge_token else None
        if apple_post:
            request.shellui_apple_oauth_post = apple_post
        try:
            token_bundle = exchange_code_for_token(
                provider=provider,
                code=code,
                redirect_uri=callback_url,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                pkce_code_verifier=consume_oauth_pkce_verifier(state_payload.get('nonce') or ''),
            )
            id_claims = _login_id_token_claims(
                provider=provider,
                token_bundle=token_bundle,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
            )
            if id_claims is None:
                return _oauth_id_token_invalid_response(
                    request=request,
                    provider=provider,
                    company=company,
                    client_tz=client_tz,
                    client_dev=client_dev,
                    redirect_to_raw=redirect_to,
                )
            userinfo = fetch_provider_userinfo(
                provider,
                token_bundle.access_token,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                redirect_uri=callback_url,
                id_token=token_bundle.id_token,
            )
            user, created, profile, resolve_err, resolve_code = _resolve_oauth_login_user(
                provider=provider,
                company=company,
                userinfo=userinfo,
                token_bundle=token_bundle,
                company_oauth_client_id=company_oauth_client_id,
                id_token_claims=id_claims,
            )
            if resolve_err or profile is None or user is None:
                record_login_event(
                    request=request,
                    outcome=LoginOutcome.FAILURE,
                    provider=provider,
                    user=None,
                    company=company,
                    failure_reason=resolve_err or 'oauth_user_resolution_failed',
                    client_timezone=client_tz,
                    client_device_id=client_dev,
                )
                identity_code = resolve_code or 'oauth_identity_failed'
                bounced = _shellui_oauth_bounce_or_json(
                    request,
                    message=resolve_err or 'Could not resolve OAuth account.',
                    error_code=identity_code,
                    redirect_to_raw=redirect_to,
                    company=company,
                )
                if isinstance(bounced, HttpResponseRedirect) or request_wants_html(request):
                    return bounced
                body = {'detail': resolve_err or 'Could not resolve OAuth account.'}
                if resolve_code:
                    body['error_code'] = resolve_code
                return Response(body, status=status.HTTP_400_BAD_REQUEST)
            avatar_url = profile.avatar_url
            email = profile.email
        except ShelluiOAuthError as exc:
            return _oauth_provider_error_response(
                request=request,
                exc=exc,
                provider=provider,
                company=company,
                client_tz=client_tz,
                client_dev=client_dev,
                redirect_to_raw=redirect_to,
            )
        except Exception:
            # Stay below ERROR: Sentry events capture frame locals (client secret, code, tokens).
            logger.warning(
                'OAuth callback failed for provider %r (company %s)',
                provider,
                company.id,
                exc_info=True,
            )
            record_login_event(
                request=request,
                outcome=LoginOutcome.FAILURE,
                provider=provider,
                user=None,
                company=company,
                failure_reason=_OAUTH_SIGNIN_FAILED_REASON,
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
            bounced = _shellui_oauth_bounce_or_json(
                request,
                message=_OAUTH_SIGNIN_FAILED_DETAIL,
                error_code='token_exchange_failed',
                redirect_to_raw=redirect_to,
                company=company,
            )
            if isinstance(bounced, HttpResponseRedirect) or request_wants_html(request):
                return bounced
            return Response(
                {'detail': _OAUTH_SIGNIN_FAILED_DETAIL, 'error_code': 'token_exchange_failed'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        emit_oauth_user_created_if_new(company, user, created=created, oauth_provider=provider)
        join_email = email if profile.email_verified_for_link else None
        join = apply_company_join(company, user, email=join_email)
        _link_social_account(user=user, profile=profile, userinfo=userinfo)

        cache.set(
            f"shellui:user_metadata:{user.id}",
            {
                'name': user.get_full_name() or user.get_username(),
                'full_name': user.get_full_name() or user.get_username(),
                'avatar_url': avatar_url,
            },
            timeout=60 * 60 * 24 * 30,
        )
        if not join.allowed:
            record_login_event(
                request=request,
                outcome=LoginOutcome.FAILURE,
                provider=provider,
                user=user,
                company=company,
                failure_reason=join.error_code or 'access_denied',
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
            return _join_denied_response(decision=join, redirect_to=redirect_to, request=request)
        if should_skip_oauth_confirm(provider, email=email, userinfo=userinfo):
            if not is_company_access_enabled(company, user):
                return _join_denied_response(
                    decision=JoinDecision(
                        allowed=False,
                        error_code='access_denied',
                        message='Access denied for this company.',
                    ),
                    redirect_to=redirect_to,
                    request=request,
                )
            return _finalize_shellui_oauth_login(
                request,
                user=user,
                company=company,
                provider=provider,
                redirect_to=redirect_to,
                avatar_url=avatar_url,
                client_tz=client_tz,
                client_dev=client_dev,
                token_delivery=state_payload.get('token_delivery'),
                code_challenge=state_payload.get('code_challenge'),
            )
        return _render_oauth_confirm_page(
            request,
            user=user,
            company=company,
            provider=provider,
            redirect_to=redirect_to,
            avatar_url=avatar_url,
            company_oauth_client_id=company_oauth_client_id,
            client_tz=client_tz,
            client_dev=client_dev,
            token_delivery=state_payload.get('token_delivery'),
            code_challenge=state_payload.get('code_challenge'),
        )


@extend_schema_view(
    get=extend_schema(
        tags=['auth-social'],
        summary='Confirm OAuth sign-in in the browser',
        responses={
            200: OpenApiResponse(description='HTML confirmation page'),
            400: OpenApiResponse(description='Invalid confirmation token or action'),
            404: OpenApiResponse(description='Company not found'),
        },
        auth=[],
    ),
    post=extend_schema(
        tags=['auth-social'],
        summary='Complete OAuth sign-in after confirmation',
        responses={
            302: OpenApiResponse(description='Redirect with tokens in URL fragment'),
            400: OpenApiResponse(description='Invalid confirmation'),
        },
        auth=[],
    ),
)
@rate_limit('oauth')
@method_decorator(csrf_protect, name='dispatch')
class ShellUIOAuthConfirmView(APIView):
    """Browser confirmation step after provider OAuth, before JWT fragment redirect."""

    permission_classes = [AllowAny]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        if str(request.GET.get('action', '')).strip().lower() != 'switch':
            return Response({'error': 'Invalid action.'}, status=status.HTTP_400_BAD_REQUEST)
        payload, err = parse_oauth_confirm_token(request.GET.get('confirm_token'))
        if err or not payload:
            return Response({'error': err or 'Invalid confirmation.'}, status=status.HTTP_400_BAD_REQUEST)
        try:
            company = Company.objects.get(pk=int(payload['company_id']))
        except Company.DoesNotExist:
            return Response({'error': 'Company not found.'}, status=status.HTTP_404_NOT_FOUND)
        provider = payload['provider']
        company_oauth_client_id = payload.get('company_oauth_client_id')
        redirect_to, rerr = validate_redirect_to_for_company(
            company=company,
            request=request,
            redirect_to_raw=payload['redirect_to'],
        )
        if rerr or not redirect_to:
            return Response({'error': rerr or 'Invalid redirect.'}, status=status.HTTP_400_BAD_REQUEST)
        company_oauth_client_id = payload.get('company_oauth_client_id')
        if provider not in _enabled_oauth_providers(company):
            return Response({'error': 'Provider not enabled.'}, status=status.HTTP_400_BAD_REQUEST)
        authorize_params = {
            'provider': provider,
            'company_id': str(company.id),
            'redirect_to': redirect_to,
            'switch_account': '1',
        }
        if company_oauth_client_id:
            authorize_params['company_oauth_client_id'] = str(company_oauth_client_id)
        client_tz = payload.get('client_timezone')
        if client_tz:
            authorize_params['client_timezone'] = client_tz
        client_dev = payload.get('client_device_id')
        if client_dev:
            authorize_params['client_device_id'] = client_dev
        if payload.get('code_challenge'):
            authorize_params['code_challenge'] = payload['code_challenge']
            authorize_params['code_challenge_method'] = 'S256'
        authorize_path = f"{reverse('shellui-authorize')}?{urlencode(authorize_params)}"
        return HttpResponseRedirect(request.build_absolute_uri(authorize_path))
    def post(self, request):
        payload, err = parse_oauth_confirm_token(request.POST.get('confirm_token'))
        if err or not payload:
            return Response({'error': err or 'Invalid confirmation.'}, status=status.HTTP_400_BAD_REQUEST)
        try:
            user = User.objects.get(pk=int(payload['user_id']))
            company = Company.objects.get(pk=int(payload['company_id']))
        except User.DoesNotExist:
            return Response({'error': 'User not found.'}, status=status.HTTP_404_NOT_FOUND)
        except Company.DoesNotExist:
            return Response({'error': 'Company not found.'}, status=status.HTTP_404_NOT_FOUND)

        provider = payload['provider']
        redirect_to, rerr = validate_redirect_to_for_company(
            company=company,
            request=request,
            redirect_to_raw=payload['redirect_to'],
        )
        if rerr or not redirect_to:
            return _render_oauth_confirm_page(
                request,
                user=user,
                company=company,
                provider=payload['provider'],
                redirect_to=payload['redirect_to'],
                avatar_url=payload.get('avatar_url'),
                company_oauth_client_id=payload.get('company_oauth_client_id'),
                client_tz=payload.get('client_timezone') or '',
                client_dev=payload.get('client_device_id'),
                error_message=rerr or 'Invalid redirect.',
                token_delivery=payload.get('token_delivery'),
                code_challenge=payload.get('code_challenge'),
            )

        if not is_company_access_enabled(company, user):
            return _join_denied_response(
                decision=JoinDecision(
                    allowed=False,
                    error_code='access_denied',
                    message='Access denied for this company.',
                ),
                redirect_to=redirect_to,
                request=request,
            )

        return _finalize_shellui_oauth_login(
            request,
            user=user,
            company=company,
            provider=provider,
            redirect_to=redirect_to,
            avatar_url=payload.get('avatar_url'),
            client_tz=payload.get('client_timezone') or '',
            client_dev=payload.get('client_device_id'),
            token_delivery=payload.get('token_delivery'),
            code_challenge=payload.get('code_challenge'),
        )


@extend_schema_view(
    post=extend_schema(
        tags=['auth-social'],
        summary='Exchange one-time OAuth session code for Shellui tokens',
        description=(
            'Preferred token delivery after OAuth login (H-03). The browser is redirected to '
            f'`redirect_to?{OAUTH_SESSION_CODE_PARAM}=…` instead of a URL fragment. '
            'POST the code with the same `redirect_to` URL and the S256 `code_verifier`. '
            'Every redirect, including http(s), requires that verifier. For an http(s) redirect '
            'the Origin header is required and must match the redirect origin. A missing Origin '
            'is rejected. A custom-scheme redirect skips the Origin check only after the '
            'verifier matches, because a desktop app has no matching browser origin.'
        ),
        auth=[],
        request=ShellUIOAuthSessionExchangeSerializer,
        responses={
            200: OpenApiResponse(description='Shellui token payload'),
            400: OpenApiResponse(description='Invalid or expired auth code'),
        },
    ),
)
@rate_limit('token_exchange')
class ShellUIOAuthSessionView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        serializer = ShellUIOAuthSessionExchangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        payload, err = redeem_oauth_session_code(
            code=validated['auth_code'],
            redirect_to=validated['redirect_to'],
            request_origin=(request.headers.get('Origin') or '').strip() or None,
            code_verifier=validated.get('code_verifier') or None,
        )
        if err or not payload:
            body = {'error': err or 'Invalid auth code.'}
            pkce_code = error_code_for_pkce_message(err)
            if pkce_code:
                body['error_code'] = pkce_code
            return Response(body, status=status.HTTP_400_BAD_REQUEST)
        return Response(payload)


@extend_schema_view(
    post=extend_schema(
        tags=['auth-social'],
        summary='Exchange OAuth code for Shellui tokens',
        description=(
            'Deprecated for new shells: prefer identity /api/v1/oauth/callback fragment bounce. '
            'Still used by older SPA callbacks that receive provider ?code= directly. '
            'Exchanges provider authorization code and returns Shellui tokens as JSON.'
        ),
        auth=[],
        request=ShellUIOAuthExchangeSerializer,
        responses={
            200: OpenApiResponse(description='Token payload returned'),
            400: OpenApiResponse(description='Invalid payload or provider exchange failure'),
        },
    ),
)
@rate_limit('oauth')
class ShellUIOAuthExchangeView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        company, company_err = _required_company_from_request(request)
        if company_err:
            return company_err
        serializer = ShellUIOAuthExchangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        provider = str(validated['provider']).strip().lower()
        code = str(validated['code']).strip()
        company_oauth_client_id = validated.get('company_oauth_client_id')
        _, oauth_client_err = _get_company_oauth_client(company, provider, company_oauth_client_id)
        if oauth_client_err:
            return Response({'error': oauth_client_err}, status=status.HTTP_400_BAD_REQUEST)
        redirect_uri, rerr = validate_redirect_uri_for_company(
            company=company,
            request=request,
            redirect_uri_raw=validated['redirect_uri'],
        )
        if rerr or not redirect_uri:
            return Response({'error': rerr or 'Invalid redirect_uri.'}, status=status.HTTP_400_BAD_REQUEST)
        pkce_err = presented_pkce_error(request.data, required=is_custom_scheme_redirect(redirect_uri))
        if pkce_err:
            return Response({'error': pkce_err[0], 'error_code': pkce_err[1]}, status=status.HTTP_400_BAD_REQUEST)
        client_tz = validated.get('client_timezone') or ''
        client_dev = validated.get('client_device_id') or None
        try:
            token_bundle = exchange_code_for_token(
                provider=provider,
                code=code,
                redirect_uri=redirect_uri,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
            )
            id_claims = _login_id_token_claims(
                provider=provider,
                token_bundle=token_bundle,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
            )
            if id_claims is None:
                return _oauth_id_token_invalid_response(
                    request=request,
                    provider=provider,
                    company=company,
                    client_tz=client_tz,
                    client_dev=client_dev,
                )
            userinfo = fetch_provider_userinfo(
                provider,
                token_bundle.access_token,
                request=request,
                company_id=company.id,
                company_oauth_client_id=company_oauth_client_id,
                redirect_uri=redirect_uri,
                id_token=token_bundle.id_token,
            )
            user, created, profile, resolve_err, resolve_code = _resolve_oauth_login_user(
                provider=provider,
                company=company,
                userinfo=userinfo,
                token_bundle=token_bundle,
                company_oauth_client_id=company_oauth_client_id,
                id_token_claims=id_claims,
            )
            if resolve_err or profile is None or user is None:
                record_login_event(
                    request=request,
                    outcome=LoginOutcome.FAILURE,
                    provider=provider,
                    user=None,
                    company=company,
                    failure_reason=resolve_err or 'oauth_user_resolution_failed',
                    client_timezone=client_tz,
                    client_device_id=client_dev,
                )
                body = {'detail': resolve_err or 'Could not resolve OAuth account.'}
                if resolve_code:
                    body['error_code'] = resolve_code
                return Response(body, status=status.HTTP_400_BAD_REQUEST)
            avatar_url = profile.avatar_url
            email = profile.email
        except ShelluiOAuthError as exc:
            return _oauth_provider_error_response(
                request=request,
                exc=exc,
                provider=provider,
                company=company,
                client_tz=client_tz,
                client_dev=client_dev,
            )
        except Exception:
            record_login_event(
                request=request,
                outcome=LoginOutcome.FAILURE,
                provider=provider,
                user=None,
                company=company,
                failure_reason=_OAUTH_SIGNIN_FAILED_REASON,
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
            return Response(
                {'detail': _OAUTH_SIGNIN_FAILED_DETAIL, 'error_code': 'token_exchange_failed'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        emit_oauth_user_created_if_new(company, user, created=created, oauth_provider=provider)
        join_email = email if profile.email_verified_for_link else None
        join = apply_company_join(company, user, email=join_email)
        _link_social_account(user=user, profile=profile, userinfo=userinfo)

        cache.set(
            f"shellui:user_metadata:{user.id}",
            {
                'name': user.get_full_name() or user.get_username(),
                'full_name': user.get_full_name() or user.get_username(),
                'avatar_url': avatar_url,
            },
            timeout=60 * 60 * 24 * 30,
        )
        if not join.allowed:
            record_login_event(
                request=request,
                outcome=LoginOutcome.FAILURE,
                provider=provider,
                user=user,
                company=company,
                failure_reason=join.error_code or 'access_denied',
                client_timezone=client_tz,
                client_device_id=client_dev,
            )
            return _join_denied_response(decision=join)
        _notify_user_logged_in_for_oauth(request, user)
        payload = _issue_shellui_tokens(user, company=company, avatar_url=avatar_url, oauth_provider=provider)
        auth_metrics.record_successful_login(provider, company_id=company.id)
        record_login_event(
            request=request,
            outcome=LoginOutcome.SUCCESS,
            provider=provider,
            user=user,
            company=company,
            client_timezone=client_tz,
            client_device_id=client_dev,
        )
        return Response(payload, status=status.HTTP_200_OK)


@extend_schema_view(
    post=extend_schema(
        tags=['auth-session'],
        summary='Refresh access token using refresh token',
        description=(
            'Issue a new Shellui token pair from a valid refresh token. '
            'Send `refresh_token` in the JSON body. Bearer access token is optional; '
            'when omitted, `company_id` is taken from the refresh token.'
        ),
        parameters=[
            OpenApiParameter(
                name='grant_type',
                type=str,
                location=OpenApiParameter.QUERY,
                required=False,
                description='Must be refresh_token.',
            ),
        ],
        request=ShellUIRefreshTokenSerializer,
        responses={
            200: OpenApiResponse(description='New access_token and refresh_token payload'),
            400: OpenApiResponse(description='Unsupported grant_type or missing refresh_token'),
            401: OpenApiResponse(description='Invalid refresh token'),
        },
    ),
)
@rate_limit('token_refresh')
class ShellUITokenView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        logger.info(
            'token refresh request origin=%s referer=%s ua=%s',
            request.headers.get('Origin') or '-',
            # Path only: the Referer query can carry shellui_auth_code or other one-time secrets.
            url_without_query(request.headers.get('Referer')) or '-',
            (request.headers.get('User-Agent') or '-')[:120],
        )
        grant_type = request.GET.get('grant_type') or request.data.get('grant_type')
        if grant_type != 'refresh_token':
            return Response(
                {'error': 'Only grant_type=refresh_token is supported.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        refresh_token = request.data.get('refresh_token')
        if not isinstance(refresh_token, str) or not refresh_token.strip():
            return Response({'error': 'Missing refresh_token.'}, status=status.HTTP_400_BAD_REQUEST)
        try:
            refresh = ShellUIRefreshToken(refresh_token)
            user_id = refresh.get('user_id')
            user = User.objects.get(pk=user_id)
        except Exception:
            return Response({'error': 'Invalid refresh token.'}, status=status.HTTP_401_UNAUTHORIZED)

        session, session_err = validate_refresh_session(refresh)
        if session_err:
            return Response({'error': session_err}, status=status.HTTP_401_UNAUTHORIZED)

        actor = _authenticate_bearer_user(request)
        if actor is not None and int(actor.pk) != int(user.pk):
            return Response(
                {'error': 'Refresh token does not belong to authenticated user.'},
                status=status.HTTP_403_FORBIDDEN,
            )

        company, company_err = _required_company_for_token_refresh(request, refresh=refresh, user=user)
        if company_err:
            return company_err

        prior_meta = refresh.get('user_metadata')
        prior_avatar = None
        if isinstance(prior_meta, dict):
            prior_avatar = _normalize_avatar_url(prior_meta.get('avatar_url'))

        prior_app = refresh.get('app_metadata')
        prior_auth_time = refresh.get('auth_time')
        touch_user_last_seen(user)

        assert session is not None
        refresh_lifetime = None
        session_max_exp = None
        staff_cap = refresh.get('cli_staff_session_exp')
        if staff_cap is not None:
            try:
                cap_i = int(staff_cap)
            except (TypeError, ValueError):
                cap_i = None
            now_i = int(datetime.now(timezone.utc).timestamp())
            if cap_i is None or cap_i <= now_i:
                revoke_refresh_session(session)
                return Response({'error': 'Refresh token expired.'}, status=status.HTTP_401_UNAUTHORIZED)
            remaining = max(1, cap_i - now_i)
            normal = settings.SIMPLE_JWT['REFRESH_TOKEN_LIFETIME']
            refresh_lifetime = min(normal, timedelta(seconds=remaining)) if isinstance(normal, timedelta) else timedelta(seconds=remaining)
            session_max_exp = cap_i
        prior_auth_int = None
        if prior_auth_time is not None:
            try:
                prior_auth_int = int(prior_auth_time)
            except (TypeError, ValueError):
                prior_auth_int = None
        from django.db import transaction

        from apps.companies.models import CompanyMembership

        with transaction.atomic():
            # Same row the membership save locks, so this mint cannot land after a disable's revoke.
            membership = (
                CompanyMembership.objects.select_for_update().filter(company=company, user=user).first()
            )
            session.refresh_from_db()
            if session.revoked_at is not None:
                return Response({'error': 'Refresh token has been revoked.'}, status=status.HTTP_401_UNAUTHORIZED)
            if membership is None or not membership.is_enabled:
                return Response(
                    {
                        'error': 'Company access is disabled. Contact an administrator.',
                        'error_code': 'access_pending',
                    },
                    status=status.HTTP_403_FORBIDDEN,
                )
            revoke_refresh_session(session)
            payload = _issue_shellui_tokens(
                user,
                company=company,
                avatar_url=prior_avatar,
                prior_app_metadata=prior_app if isinstance(prior_app, dict) else None,
                prior_auth_time=prior_auth_int,
                family_id=session.family_id,
                refresh_lifetime=refresh_lifetime,
                session_max_exp=session_max_exp,
                session_kind=session.kind,
                session_user_agent=session.user_agent,
                browser_session_key=session.browser_session_key,
            )
        return Response(payload)


@extend_schema_view(
    post=extend_schema(
        tags=['auth-session'],
        summary='Logout current session',
        description=(
            'Shellui-compatible logout endpoint. Requires a valid Bearer access token; '
            '`company_id` may be omitted when the JWT includes `company_id`. '
            'Revokes the local session and tokens, then returns. Back-channel logout is sent afterward.'
        ),
        responses={
            200: OpenApiResponse(description='Logout acknowledged'),
            401: OpenApiResponse(description='Missing or invalid Bearer token'),
        },
    ),
)
class ShellUILogoutView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUILogoutSerializer

    def post(self, request):
        _company, company_err = _required_company_from_request(request, user=request.user)
        if company_err:
            return company_err

        request_auth = getattr(request, 'auth', None)
        if request_auth is not None and hasattr(request_auth, 'get'):
            access_jti = request_auth.get('jti')
            access_exp = request_auth.get('exp')
            if access_jti and access_exp is not None:
                denylist_access_jti(str(access_jti), exp_unix=int(access_exp))
            sid = request_auth.get('sid')
            if sid:
                revoke_session_by_sid(sid)

        refresh_token = request.data.get('refresh_token')
        if isinstance(refresh_token, str) and refresh_token.strip():
            try:
                refresh = ShellUIRefreshToken(refresh_token.strip())
                revoke_refresh_by_jti(str(refresh.get('jti') or ''))
            except Exception:
                pass

        from apps.federation.backchannel import schedule_backchannel_logout

        schedule_backchannel_logout(user=request.user)
        from apps.federation.session import forget_provider_session

        forget_provider_session(request)
        return Response({'success': True})


@extend_schema_view(
    get=extend_schema(
        tags=['auth-profile'],
        summary='Get current user profile and metadata',
        description=(
            'Return authenticated user identity plus app_metadata/user_metadata. '
            'Requires bearer access token.'
        ),
        responses={
            200: OpenApiResponse(description='Shellui user payload with metadata and preferences'),
            401: OpenApiResponse(description='Missing or invalid bearer token'),
        },
    ),
    put=extend_schema(
        tags=['auth-profile'],
        summary='Update current user metadata',
        description=(
            'Merge metadata from request.data into cached user_metadata. '
            'If shelluiPreferences are present, they are validated and persisted to UserPreference.'
        ),
        responses={
            200: OpenApiResponse(description='Updated user payload with merged metadata'),
            400: OpenApiResponse(description='Request body must include object field `data`'),
            401: OpenApiResponse(description='Missing or invalid bearer token'),
        },
    ),
    patch=extend_schema(
        tags=['auth-profile'],
        summary='Update current user display name',
        description=(
            'Set the display name from JSON `{"name": "Ada Lovelace"}`. Stored as `first_name` '
            '(first word) and `last_name` (the rest), so `user_metadata.name` in new tokens and '
            '`GET /api/v1/user` reflects it. OAuth, SAML, and magic link sign-ins never overwrite '
            'a name once set; SCIM provisioning and admin user updates can.'
        ),
        request=ShellUIUserProfileUpdateSerializer,
        responses={
            200: OpenApiResponse(description='Updated user payload'),
            400: OpenApiResponse(description='Missing, blank, or too long name'),
            401: OpenApiResponse(description='Missing or invalid bearer token'),
        },
    ),
    delete=extend_schema(
        tags=['auth-profile'],
        summary='Delete current user account (self-service)',
        description=(
            'Permanently delete the authenticated user account for the token company '
            '(GDPR/RGPD erasure support). Requires JSON body `{"confirm": true}`. Session access '
            'JWT only (not personal access tokens); the access token must be recently issued '
            '(`auth_time` within `SELF_SERVICE_ACCOUNT_DELETE_MAX_IAT_AGE`, default 5m). '
            'When the user is still linked to another company (membership, ownership or group), '
            'only this company membership and its company-scoped data (sessions, tokens, groups, '
            'ownership, company OAuth links) are removed and the account stays for the other '
            'companies. Otherwise the user row is deleted. Emits `identity.user.deleted` for this '
            'company with `source: self`. Refused with 409 `last_company_owner` when the user is '
            'the only owner of this company; ownership of other companies never blocks the delete.'
        ),
        request=ShellUIUserDeleteSerializer,
        responses={
            204: OpenApiResponse(description='Account deleted'),
            400: OpenApiResponse(description='Missing or false confirm flag'),
            401: OpenApiResponse(description='Missing or invalid bearer token'),
            403: OpenApiResponse(description='PAT or stale access token'),
            409: OpenApiResponse(description='User is the only owner of an affected company'),
        },
    ),
)
class ShellUIUserView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        user = _authenticate_bearer_user(request)
        if not user:
            return Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
        company, company_err = _required_company_from_request(request, user=user)
        if company_err:
            return company_err
        user = User.objects.select_related('activity').get(pk=user.pk)
        cache_key = f"shellui:user_metadata:{user.id}"
        user_metadata = cache.get(cache_key) or {
            'name': user.get_full_name() or user.get_username(),
            'full_name': user.get_full_name() or user.get_username(),
            'avatar_url': None,
            'is_staff': bool(user.is_staff),
        }
        _apply_display_name(user, user_metadata)
        user_metadata['is_staff'] = bool(user.is_staff)
        user_metadata['is_company_owner'] = _is_user_company_owner(user, company)
        user_metadata['is_company_admin'] = False
        user_metadata['shelluiPreferences'] = _user_preferences_payload(user)
        user_metadata['groups'] = _user_group_names(user, company)
        user_metadata['last_seen_at'] = _last_seen_at_for_user(user)
        _enrich_user_metadata_avatar(user, user_metadata)
        return Response(
            {
                'id': str(user.id),
                'email': user.email,
                'app_metadata': {'provider': 'django', 'company_id': company.id},
                'user_metadata': user_metadata,
            }
        )

    def patch(self, request):
        user = _authenticate_bearer_user(request)
        if not user:
            return Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
        _company, company_err = _required_company_from_request(request, user=user)
        if company_err:
            return company_err
        serializer = ShellUIUserProfileUpdateSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        before = profile_snapshot(user, _company)
        first, _, last = serializer.validated_data['name'].partition(' ')
        user.first_name = first
        user.last_name = last
        user.save(update_fields=['first_name', 'last_name'])
        cache_key = f'shellui:user_metadata:{user.id}'
        cached = cache.get(cache_key)
        if isinstance(cached, dict):
            _apply_display_name(user, cached)
            cache.set(cache_key, cached, timeout=60 * 60 * 24 * 30)
        emit_user_updated_if_changed(_company, user, source='rest', before=before)
        return self.get(request)

    def put(self, request):
        user = _authenticate_bearer_user(request)
        if not user:
            return Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
        company, company_err = _required_company_from_request(request, user=user)
        if company_err:
            return company_err
        user = User.objects.select_related('activity').get(pk=user.pk)
        data = request.data.get('data')
        if not isinstance(data, dict):
            return Response(
                {'error': 'Expected JSON body with object field `data`.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        data = {k: v for k, v in data.items() if k not in _SHELLUI_JWT_PRIVILEGED_METADATA_KEYS}
        before = profile_snapshot(user, company)
        cache_key = f"shellui:user_metadata:{user.id}"
        current = cache.get(cache_key) or {}
        merged = {**current, **data}
        incoming_preferences = merged.get('shelluiPreferences')
        if isinstance(incoming_preferences, dict):
            serializer = UserPreferenceSerializer(data=incoming_preferences)
            if serializer.is_valid():
                preference, _ = UserPreference.objects.get_or_create(user=user)
                validated = serializer.validated_data
                if 'themeName' in validated:
                    preference.theme_name = validated['themeName']
                if 'language' in validated:
                    preference.language = validated['language']
                if 'region' in validated:
                    preference.region = validated['region']
                if 'colorScheme' in validated:
                    preference.color_scheme = validated['colorScheme']
                preference.save()
                merged['shelluiPreferences'] = _user_preferences_payload(user)
        else:
            merged['shelluiPreferences'] = _user_preferences_payload(user)
        merged['groups'] = _user_group_names(user, company)
        merged.pop('last_seen_at', None)
        merged['last_seen_at'] = _last_seen_at_for_user(user)
        _apply_display_name(user, merged)
        merged['is_staff'] = bool(user.is_staff)
        merged['is_company_owner'] = _is_user_company_owner(user, company)
        merged['is_company_admin'] = False
        _enrich_user_metadata_avatar(user, merged)
        cache.set(cache_key, merged, timeout=60 * 60 * 24 * 30)
        if 'avatar_url' not in data:
            before = {**before, 'avatar_url': profile_snapshot(user, company)['avatar_url']}
        emit_user_updated_if_changed(company, user, source='rest', before=before)
        return Response(
            {
                'id': str(user.id),
                'email': user.email,
                'app_metadata': {'provider': 'django', 'company_id': company.id},
                'user_metadata': merged,
            }
        )

    def delete(self, request):
        user = _authenticate_bearer_user(request)
        if not user:
            return Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
        company, company_err = _required_company_from_request(request, user=user)
        if company_err:
            return company_err

        serializer = ShellUIUserDeleteSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        if not serializer.validated_data['confirm']:
            return Response(
                {'error': 'Set confirm to true to delete your account.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        blocked = check_self_service_account_delete_allowed(request, user, company)
        if blocked is not None:
            return blocked

        request_auth = getattr(request, 'auth', None)
        if request_auth is not None and hasattr(request_auth, 'get'):
            access_jti = request_auth.get('jti')
            access_exp = request_auth.get('exp')
            if access_jti and access_exp is not None:
                denylist_access_jti(str(access_jti), exp_unix=int(access_exp))

        refresh_token = request.data.get('refresh_token')
        if isinstance(refresh_token, str) and refresh_token.strip():
            try:
                refresh = ShellUIRefreshToken(refresh_token.strip())
                revoke_refresh_by_jti(str(refresh.get('jti') or ''))
            except Exception:
                pass

        delete_user_for_company(user, company, source='self')
        return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema_view(
    get=extend_schema(
        tags=['auth-preferences'],
        summary='Get current user preferences',
        description='Return persisted Shellui preferences for the authenticated user.',
        responses={
            200: OpenApiResponse(description='Current preferences payload'),
            401: OpenApiResponse(description='Missing or invalid bearer token'),
        },
    ),
    put=extend_schema(
        tags=['auth-preferences'],
        summary='Upsert current user preferences',
        description='Validate and persist partial or full preference payload for authenticated user.',
        request=UserPreferenceSerializer,
        responses={
            200: OpenApiResponse(description='Updated preferences payload'),
            400: OpenApiResponse(description='Invalid preference payload'),
            401: OpenApiResponse(description='Missing or invalid bearer token'),
        },
    ),
    delete=extend_schema(
        tags=['auth-preferences'],
        summary='Delete current user preferences',
        description='Delete persisted preferences for the authenticated user.',
        responses={
            204: OpenApiResponse(description='Preferences deleted'),
            401: OpenApiResponse(description='Missing or invalid bearer token'),
        },
    ),
)
class ShellUIPreferenceView(APIView):
    permission_classes = [ShellUIPermission]

    def get(self, request):
        user = _authenticate_bearer_user(request)
        if not user:
            return Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
        _company, company_err = _required_company_from_request(request, user=user)
        if company_err:
            return company_err

        return Response(_user_preferences_payload(user), status=status.HTTP_200_OK)

    def put(self, request):
        user = _authenticate_bearer_user(request)
        if not user:
            return Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
        _company, company_err = _required_company_from_request(request, user=user)
        if company_err:
            return company_err

        serializer = UserPreferenceSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        before = profile_snapshot(user, _company)

        preference, _ = UserPreference.objects.get_or_create(user=user)
        validated = serializer.validated_data
        if 'themeName' in validated:
            preference.theme_name = validated['themeName']
        if 'language' in validated:
            preference.language = validated['language']
        if 'region' in validated:
            preference.region = validated['region']
        if 'colorScheme' in validated:
            preference.color_scheme = validated['colorScheme']
        preference.save()
        emit_user_updated_if_changed(_company, user, source='rest', before=before)
        return Response(_user_preferences_payload(user), status=status.HTTP_200_OK)

    def delete(self, request):
        user = _authenticate_bearer_user(request)
        if not user:
            return Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
        _company, company_err = _required_company_from_request(request, user=user)
        if company_err:
            return company_err

        before = profile_snapshot(user, _company)
        UserPreference.objects.filter(user=user).delete()
        emit_user_updated_if_changed(_company, user, source='rest', before=before)
        return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_users'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-users'],
        parameters=[
            OpenApiParameter(
                name='q',
                type=str,
                location=OpenApiParameter.QUERY,
                description='Search email, username, name, or numeric id.',
            ),
            OpenApiParameter(name='page', type=int, location=OpenApiParameter.QUERY, required=False),
            OpenApiParameter(name='page_size', type=int, location=OpenApiParameter.QUERY, required=False),
        ],
    ),
)
class ShellUIAdminUserListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err

        raw_q = request.GET.get('q', '') or ''
        q = raw_q.strip()
        try:
            page = max(1, int(request.GET.get('page') or 1))
            page_size = min(100, max(1, int(request.GET.get('page_size') or 20)))
        except (TypeError, ValueError):
            return Response(
                {'error': 'Invalid page or page_size.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        qs = (
            User.objects.filter(companies=company).distinct().order_by('-id').select_related('activity').prefetch_related('groups')
        )
        if q:
            q_filter = (
                Q(email__icontains=q)
                | Q(username__icontains=q)
                | Q(first_name__icontains=q)
                | Q(last_name__icontains=q)
            )
            if q.isdigit():
                q_filter |= Q(pk=int(q))
            qs = qs.filter(q_filter)

        total = qs.count()
        start = (page - 1) * page_size
        results = [_admin_user_payload(u, company) for u in qs[start : start + page_size]]
        return Response(
            {
                'count': total,
                'page': page,
                'page_size': page_size,
                'results': results,
            }
        )


def _agent_cannot_touch_owner_response(request, company, target) -> Response | None:
    """403 when an agent tries to remove or disable a company owner.

    An agent acts as the person who created it, but who owns a company is a human decision.
    No approval mode lets an agent grant, move, disable or remove ownership. This holds for
    the owner's own agent too, and after a person approved the call.
    """
    from apps.agents.permissions import is_agent_request

    if not is_agent_request(request):
        return None
    if not _is_user_company_owner(target, company):
        return None
    return Response(
        {
            'error': 'Agents cannot remove or disable a company owner.',
            'error_code': 'agent_cannot_change_owners',
        },
        status=status.HTTP_403_FORBIDDEN,
    )


def _agent_cannot_change_signin_or_credentials_response(request) -> Response | None:
    """403 when an agent tries to change how people sign in, or to create or set a credential.

    Where redirects may go, which identity providers a company uses, SCIM tokens, personal
    access tokens and webhook secrets decide who can sign in as whom. A change in any of them
    can take over an account, so it stays a human decision. No approval mode changes this, and
    it holds after a person approved the call. Reads and revokes are not refused.
    """
    from apps.agents.permissions import is_agent_request

    if not is_agent_request(request):
        return None
    return Response(
        {
            'error': 'Agents cannot change sign-in or credentials.',
            'error_code': 'agent_cannot_manage_credentials',
        },
        status=status.HTTP_403_FORBIDDEN,
    )


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_users'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-users'],
    ),
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_users'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-users'],
        request=ShellUIAdminUserUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_users'),
        tags=['directory-users'],
        responses={**ADMIN_API_ERRORS, 
            204: OpenApiResponse(description='User removed from the company'),
            400: OpenApiResponse(description='Caller tried to delete themselves'),
            403: OpenApiResponse(description='Not staff or owner, or owner targeting a staff user'),
            404: OpenApiResponse(description='User is not a member of this company'),
            409: OpenApiResponse(description='User is the only owner of an affected company'),
        },
    ),
)
class ShellUIAdminUserDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            target = User.objects.select_related('activity').get(pk=pk, companies=company)
        except User.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(_admin_user_payload(target, company))

    def put(self, request, pk):
        actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            target = User.objects.select_related('activity').get(pk=pk, companies=company)
        except User.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)

        admin_only = admin_only_user_fields_response(request.data)
        if admin_only is not None:
            return admin_only

        serializer = ShellUIAdminUserUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data

        if 'is_active' in validated:
            refused = _agent_cannot_touch_owner_response(request, company, target)
            if refused is not None:
                return refused

        if validated.get('is_active') is False and is_last_enabled_owner(company, target):
            return Response(
                {
                    'error': 'Add another owner before disabling the last owner of this company.',
                    'error_code': ERROR_LAST_ENABLED_OWNER,
                },
                status=status.HTTP_409_CONFLICT,
            )

        if target.pk == actor.pk:
            if validated.get('is_active') is False:
                return Response(
                    {'error': 'You cannot disable your own company access.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        before = profile_snapshot(target, company)

        def emit_profile():
            profile_before = before
            payload = validated.get('data')
            if not (isinstance(payload, dict) and 'avatar_url' in payload):
                profile_before = {
                    **before,
                    'avatar_url': profile_snapshot(target, company)['avatar_url'],
                }
            emit_user_updated_if_changed(company, target, source='admin', before=profile_before)

        was_company_enabled = is_company_access_enabled(company, target)
        update_fields: list[str] = []
        if 'first_name' in validated:
            target.first_name = validated['first_name']
            update_fields.append('first_name')
        if 'last_name' in validated:
            target.last_name = validated['last_name']
            update_fields.append('last_name')
        if update_fields:
            target.save(update_fields=list(dict.fromkeys(update_fields)))

        if 'is_active' in validated:
            set_company_access(company, target, enabled=bool(validated['is_active']))
            if (not was_company_enabled) and bool(validated['is_active']):
                notify_user_access_enabled(company, target)

        if 'group_ids' in validated:
            requested_ids = set(validated['group_ids'])
            scim_in_request = CompanyGroup.objects.filter(
                company=company,
                source=CompanyGroup.SOURCE_SCIM,
                pk__in=requested_ids,
            )
            if scim_in_request.exists():
                scim_ids = sorted(scim_in_request.values_list('pk', flat=True))
                emit_profile()
                return Response(
                    {
                        'error': (
                            'SCIM-managed groups cannot be changed through admin user PATCH. '
                            f'Remove SCIM group ids from group_ids: {scim_ids}.'
                        ),
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )
            manual_groups = CompanyGroup.objects.filter(
                company=company,
                source=CompanyGroup.SOURCE_MANUAL,
            ).order_by('id')
            existing_manual_ids = set(manual_groups.values_list('id', flat=True))
            missing_ids = sorted(requested_ids - existing_manual_ids)
            if missing_ids:
                emit_profile()
                return Response(
                    {'error': f'Unknown manual group ids for this company: {missing_ids}.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            current_ids = set(target.company_groups.filter(pk__in=existing_manual_ids).values_list('pk', flat=True))
            for g in manual_groups:
                if g.id in requested_ids and g.id not in current_ids:
                    g.members.add(target)
                    emit_group_membership_changed(company, g, change='members_added', user_ids=[target.pk])
                elif g.id not in requested_ids and g.id in current_ids:
                    g.members.remove(target)
                    emit_group_membership_changed(company, g, change='members_removed', user_ids=[target.pk])

        data = validated.get('data')
        if isinstance(data, dict):
            data = {k: v for k, v in data.items() if k not in _SHELLUI_JWT_PRIVILEGED_METADATA_KEYS}
            cache_key = f"shellui:user_metadata:{target.id}"
            current = cache.get(cache_key) or {}
            merged = {**current, **data}
            merged.pop('last_seen_at', None)
            merged['is_staff'] = bool(target.is_staff)
            merged['is_company_owner'] = _is_user_company_owner(target, company)
            merged['is_company_admin'] = False
            cache.set(cache_key, merged, timeout=60 * 60 * 24 * 30)
            incoming_preferences = merged.get('shelluiPreferences')
            if isinstance(incoming_preferences, dict):
                pref_serializer = UserPreferenceSerializer(data=incoming_preferences)
                if pref_serializer.is_valid():
                    preference, _ = UserPreference.objects.get_or_create(user=target)
                    pvalidated = pref_serializer.validated_data
                    if 'themeName' in pvalidated:
                        preference.theme_name = pvalidated['themeName']
                    if 'language' in pvalidated:
                        preference.language = pvalidated['language']
                    if 'region' in pvalidated:
                        preference.region = pvalidated['region']
                    if 'colorScheme' in pvalidated:
                        preference.color_scheme = pvalidated['colorScheme']
                    preference.save()
                    merged['shelluiPreferences'] = _user_preferences_payload(target)
            else:
                merged['shelluiPreferences'] = _user_preferences_payload(target)

        emit_profile()
        return Response(_admin_user_payload(target, company))

    def delete(self, request, pk):
        actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            target = User.objects.get(pk=pk, companies=company)
        except User.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)

        refused = _agent_cannot_touch_owner_response(request, company, target)
        if refused is not None:
            return refused
        if target.pk == actor.pk:
            return Response(
                {'error': 'You cannot delete yourself here. Delete your account from Settings.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if target.is_staff and not actor.is_staff:
            return Response(
                {'error': 'Only staff may delete a staff user.'},
                status=status.HTTP_403_FORBIDDEN,
            )
        orphaned = sole_owner_companies(target, company)
        if orphaned:
            names = ', '.join(c.name for c in orphaned)
            return Response(
                {
                    'error': f'This user is the only owner of {names}. Add another owner first.',
                    'error_code': LAST_COMPANY_OWNER,
                    'companies': [{'id': c.pk, 'name': c.name} for c in orphaned],
                },
                status=status.HTTP_409_CONFLICT,
            )

        delete_user_for_company(target, company, source='admin')
        return Response(status=status.HTTP_204_NO_CONTENT)


def _admin_group_row(g: CompanyGroup) -> dict:
    return {
        'id': g.id,
        'display_name': g.display_name,
        'source': g.source,
        'user_count': getattr(g, 'user_count', g.members.count()),
    }


def _admin_group_display_name_conflict_response(
    company: Company,
    display_name: str,
    *,
    exclude_pk: int | None = None,
    operation: str = OPERATION_CREATE,
) -> Response | None:
    existing = first_display_name_conflict(company, display_name, exclude_pk=exclude_pk)
    if existing is None:
        return None
    record_group_display_name_conflict(
        company=company,
        display_name=display_name,
        conflict=existing,
        channel=ScimProvisioningEvent.CHANNEL_ADMIN,
        operation=operation,
        scim_token=None,
    )
    if existing.source == CompanyGroup.SOURCE_SCIM:
        return Response(
            {
                'error': (
                    'A SCIM-provisioned group already uses this display name. '
                    'Change or remove it in the IdP, or pick another name for this manual group.'
                ),
            },
            status=status.HTTP_409_CONFLICT,
        )
    return Response(
        {'error': 'A group with this display name already exists.'},
        status=status.HTTP_409_CONFLICT,
    )


def _forbid_scim_group_admin_mutation(group: CompanyGroup) -> Response | None:
    if group.source == CompanyGroup.SOURCE_SCIM:
        return Response(
            {
                'error': (
                    'This group is managed by SCIM provisioning and cannot be '
                    'modified or deleted via the admin API.'
                ),
            },
            status=status.HTTP_403_FORBIDDEN,
        )
    return None


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
        request=ShellUIAdminGroupCreateSerializer,
    ),
)
class ShellUIAdminGroupListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        rows = list(
            CompanyGroup.objects.filter(company=company)
            .annotate(user_count=Count('members', distinct=True))
            .values('id', 'display_name', 'source', 'user_count')
            .order_by('display_name')
        )
        return Response(rows)

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        serializer = ShellUIAdminGroupCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        display_name = str(serializer.validated_data['display_name']).strip()
        if not display_name:
            return Response({'error': 'Group display name is required.'}, status=status.HTTP_400_BAD_REQUEST)
        conflict = _admin_group_display_name_conflict_response(
            company,
            display_name,
            operation=OPERATION_CREATE,
        )
        if conflict:
            return conflict
        try:
            g = CompanyGroup.objects.create(
                company=company,
                display_name=display_name,
                source=CompanyGroup.SOURCE_MANUAL,
            )
        except IntegrityError:
            retry = _admin_group_display_name_conflict_response(
                company,
                display_name,
                operation=OPERATION_CREATE,
            )
            if retry:
                return retry
            raise
        emit_group_created(company, g)
        return Response(_admin_group_row(g), status=status.HTTP_201_CREATED)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
    ),
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
        request=ShellUIAdminGroupUpdateSerializer,
    ),
    patch=extend_schema(
        **mcp_extend_schema_kwargs('identity_update_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
        request=ShellUIAdminGroupUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_groups'),
        responses={**ADMIN_API_ERRORS},
        tags=['directory-groups'],
    ),
)
class ShellUIAdminGroupDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer
    schema_patch_keeps_required = True

    def get(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            g = CompanyGroup.objects.filter(company=company).annotate(user_count=Count('members', distinct=True)).get(pk=pk)
        except CompanyGroup.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(_admin_group_row(g))

    def put(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            g = CompanyGroup.objects.filter(company=company).annotate(user_count=Count('members', distinct=True)).get(pk=pk)
        except CompanyGroup.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        blocked = _forbid_scim_group_admin_mutation(g)
        if blocked:
            return blocked
        serializer = ShellUIAdminGroupUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        display_name = str(serializer.validated_data['display_name']).strip()
        if not display_name:
            return Response({'error': 'Group display name is required.'}, status=status.HTTP_400_BAD_REQUEST)
        conflict = _admin_group_display_name_conflict_response(
            company,
            display_name,
            exclude_pk=g.pk,
            operation=OPERATION_RENAME,
        )
        if conflict:
            return conflict
        renamed = g.display_name != display_name
        g.display_name = display_name
        try:
            g.save(update_fields=['display_name'])
        except IntegrityError:
            retry = _admin_group_display_name_conflict_response(
                company,
                display_name,
                exclude_pk=g.pk,
                operation=OPERATION_RENAME,
            )
            if retry:
                return retry
            raise
        if renamed:
            emit_group_updated(company, g, changed_fields=['display_name'])
        g = CompanyGroup.objects.filter(company=company).annotate(user_count=Count('members', distinct=True)).get(pk=g.pk)
        return Response(_admin_group_row(g))

    def patch(self, request, pk):
        return self.put(request, pk)

    def delete(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            g = CompanyGroup.objects.filter(company=company).get(pk=pk)
        except CompanyGroup.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        blocked = _forbid_scim_group_admin_mutation(g)
        if blocked:
            return blocked
        emit_group_deleted(company, g)
        g.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
        request=ShellUIAdminOAuthClientCreateSerializer,
    ),
)
class ShellUIAdminOAuthClientListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        rows = CompanyOAuthClient.objects.filter(company=company).select_related('social_app').order_by(
            'social_app__provider',
            'social_app__name',
            'id',
        )
        return Response([_oauth_client_payload(r) for r in rows])

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIAdminOAuthClientCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        enabled = set(_supported_oauth_providers())
        try:
            social_app = SocialApp.objects.get(pk=validated['social_app_id'])
        except SocialApp.DoesNotExist:
            return Response({'error': 'SocialApp not found.'}, status=status.HTTP_400_BAD_REQUEST)
        if social_app_catalog_slug(social_app) not in enabled:
            return Response(
                {'error': f"Provider '{social_app.provider}' is not supported."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        link_error = _oauth_social_app_link_response(company, social_app)
        if link_error:
            return link_error
        if not str(social_app.client_id).strip() or not str(social_app.secret).strip():
            return Response(
                {'error': 'Selected SocialApp is missing client_id or secret.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            row = CompanyOAuthClient.objects.create(
                company=company,
                social_app=social_app,
                is_active=bool(validated.get('is_active', True)),
            )
        except IntegrityError:
            duplicate = find_duplicate_for_social_app(company.id, social_app)
            if duplicate is not None:
                return _oauth_duplicate_provider_response(duplicate.social_app_id)
            return Response(
                {'error': 'This SocialApp is already mapped for this company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(_oauth_client_payload(row), status=status.HTTP_201_CREATED)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_oauth_provider_catalog'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
        parameters=[
            OpenApiParameter(
                name='include_legacy',
                type=bool,
                location=OpenApiParameter.QUERY,
                required=False,
                description='When true, include legacy providers replaced by newer modules.',
            ),
        ],
    ),
)
class ShellUIAdminOAuthProviderCatalogView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        include_legacy = str(request.GET.get('include_legacy', '')).strip().lower() in {
            '1',
            'true',
            'yes',
            'on',
        }
        catalog = get_provider_catalog()
        providers = []
        for entry in catalog.providers:
            if entry.hidden:
                continue
            if entry.legacy and not include_legacy:
                continue
            providers.append(_catalog_provider_payload(request, entry))
        from apps.authapi.oauth_catalog_meta import CONSOLE_LINK_FORMS, CONSOLE_LINK_KINDS

        return Response(
            {
                'catalog_version': catalog.catalog_version,
                'allauth_version': catalog.allauth_version,
                'console_link_kinds': list(CONSOLE_LINK_KINDS),
                'console_link_forms': list(CONSOLE_LINK_FORMS),
                'callback_url': _identity_oauth_callback_url(request),
                'providers': providers,
            }
        )


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_oauth_social_apps'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_oauth_social_apps'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
        request=ShellUIAdminOAuthSocialAppCreateSerializer,
    ),
)
class ShellUIAdminOAuthSocialAppListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        enabled_providers = set(_supported_oauth_providers())
        mappings = CompanyOAuthClient.objects.filter(company=company)
        mapping_pk_by_app = {row.social_app_id: row.pk for row in mappings}
        apps = SocialApp.objects.filter(id__in=mapping_pk_by_app.keys()).order_by('provider', 'name', 'id')
        rows = []
        for app in apps:
            if (
                _oauth_social_app_link_block(
                    company,
                    app,
                    exclude_client_pk=mapping_pk_by_app.get(app.id),
                )
                is not None
            ):
                continue
            rows.append(_oauth_social_app_payload(company, app, request=request))
        return Response(
            {
                'providers': sorted(enabled_providers),
                'social_apps': rows,
            }
        )

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        incoming = request.data.copy() if hasattr(request.data, 'copy') else dict(request.data)
        pre_slug = str(incoming.get('docs_slug') or incoming.get('provider') or '').strip().lower()
        if pre_slug == 'saml':
            incoming.setdefault('client_id', 'saml-auto')
            incoming.setdefault('client_secret', '-')
        serializer = ShellUIAdminOAuthSocialAppCreateSerializer(data=incoming)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        docs_slug = str(validated['docs_slug']).strip().lower()
        entry = resolve_catalog_slug(docs_slug)
        if entry is None or not entry.supported:
            return Response(
                {'error': f"Provider '{docs_slug}' is not supported."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if entry.allauth_id == 'saml':
            from apps.authapi.saml.organization import generate_organization_slug
            from apps.authapi.saml.settings_merge import merge_saml_social_settings

            social_settings, settings_err = merge_saml_social_settings(
                entry,
                validated,
                company_id=company.id,
            )
            if settings_err:
                err_code = settings_err if str(settings_err).startswith('error_code:') else None
                body = {'error_code': err_code.split(':', 1)[1]} if err_code else {'error': settings_err}
                return Response(body, status=status.HTTP_400_BAD_REQUEST)
            from apps.companies.saml_entity_uniqueness import find_cross_company_saml_entity_id_conflict

            idp_block = social_settings.get('idp') if isinstance(social_settings.get('idp'), dict) else {}
            entity_for_uniq = str(idp_block.get('entity_id') or '').strip()
            conflict_app = find_cross_company_saml_entity_id_conflict(
                entity_for_uniq,
                company_id=company.id,
            )
            if conflict_app is not None:
                return Response({'error_code': 'saml_idp_entity_id_in_use'}, status=status.HTTP_400_BAD_REQUEST)
        else:
            social_settings, settings_err, settings_code = _merge_social_app_settings(entry, validated)
            if settings_err:
                return Response(
                    {'error': settings_err, 'error_code': settings_code},
                    status=status.HTTP_400_BAD_REQUEST,
                )
        dedupe_key = compute_dedupe_key_for_new_app(entry, settings=social_settings)
        duplicate = find_duplicate_company_oauth_client(company.id, dedupe_key=dedupe_key)
        if duplicate is not None:
            return _oauth_duplicate_provider_response(duplicate.social_app_id)
        social_settings['created_by_company_id'] = int(company.id)
        org_slug = (
            generate_organization_slug(company_id=company.id)
            if entry.allauth_id == 'saml'
            else str(validated['client_id']).strip()
        )
        client_secret = (
            '-'
            if entry.allauth_id == 'saml'
            else str(validated['client_secret']).strip()
        )
        app = SocialApp.objects.create(
            provider=entry.allauth_id,
            provider_id=entry.social_app_provider_id(),
            name=_generated_social_app_name(entry.docs_slug, company),
            client_id=org_slug,
            secret=client_secret,
            key=str(
                validated.get('extra_settings', {}).get('key')
                or social_settings.get('key')
                or ''
            ).strip(),
            settings=social_settings,
        )
        try:
            current_site = Site.objects.get_current()
            app.sites.add(current_site)
        except Exception:
            pass
        try:
            mapping, _created = CompanyOAuthClient.objects.get_or_create(
                company=company,
                social_app=app,
                defaults={'is_active': True},
            )
        except IntegrityError:
            duplicate = find_duplicate_for_social_app(company.id, app)
            if duplicate is not None:
                app.delete()
                return _oauth_duplicate_provider_response(duplicate.social_app_id)
            raise
        return Response(
            {
                'social_app': _oauth_social_app_payload(company, app, request=request),
                'mapping': _oauth_client_payload(mapping) if mapping else None,
            },
            status=status.HTTP_201_CREATED,
        )


@extend_schema_view(
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_oauth_social_apps'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
        request=ShellUIAdminOAuthSocialAppUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_oauth_social_apps'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-social-apps'],
    ),
)
class ShellUIAdminOAuthSocialAppDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def put(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        try:
            app = SocialApp.objects.get(pk=pk)
        except SocialApp.DoesNotExist:
            return Response({'error': 'SocialApp not found.'}, status=status.HTTP_404_NOT_FOUND)
        mapping = CompanyOAuthClient.objects.filter(company=company, social_app=app).first()
        foreign = _oauth_social_app_manage_response(
            company,
            app,
            exclude_client_pk=mapping.pk if mapping is not None else None,
        )
        if foreign:
            return foreign
        if not mapping:
            return Response(
                {'error': 'This SocialApp is not mapped to the current company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        serializer = ShellUIAdminOAuthSocialAppUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        if 'client_id' in validated:
            new_client_id = str(validated['client_id']).strip()
            if new_client_id and new_client_id != str(app.client_id).strip():
                if SocialApp.objects.filter(client_id=new_client_id).exclude(pk=app.pk).exists():
                    return Response(
                        {'error_code': 'oauth_app_client_id_taken'},
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                app.client_id = new_client_id
        if 'client_secret' in validated:
            app.secret = str(validated['client_secret']).strip()
        entry = resolve_catalog_slug(social_app_catalog_slug(app))
        settings_data = app.settings if isinstance(app.settings, dict) else {}
        settings_data = dict(settings_data)
        if entry is not None and entry.allauth_id == 'saml' and 'extra_settings' in validated:
            from apps.authapi.saml.settings_merge import merge_saml_social_settings

            merged, settings_err = merge_saml_social_settings(
                entry,
                validated,
                existing=settings_data,
                company_id=company.id,
            )
            if settings_err:
                err_code = settings_err if str(settings_err).startswith('error_code:') else None
                body = {'error_code': err_code.split(':', 1)[1]} if err_code else {'error': settings_err}
                return Response(body, status=status.HTTP_400_BAD_REQUEST)
            from apps.companies.saml_entity_uniqueness import find_cross_company_saml_entity_id_conflict

            idp_block = merged.get('idp') if isinstance(merged.get('idp'), dict) else {}
            entity_for_uniq = str(idp_block.get('entity_id') or '').strip()
            conflict_app = find_cross_company_saml_entity_id_conflict(
                entity_for_uniq,
                company_id=company.id,
                exclude_social_app_id=app.pk,
            )
            if conflict_app is not None:
                return Response({'error_code': 'saml_idp_entity_id_in_use'}, status=status.HTTP_400_BAD_REQUEST)
            settings_data = merged
        elif entry is not None and ('tenant' in validated or 'extra_settings' in validated):
            merged, settings_err, settings_code = _merge_social_app_settings(
                entry,
                validated,
                existing=settings_data,
            )
            if settings_err:
                return Response(
                    {'error': settings_err, 'error_code': settings_code},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            settings_data = merged
        elif 'tenant' in validated:
            tenant = str(validated['tenant']).strip()
            if tenant:
                settings_data['tenant'] = tenant
            else:
                settings_data.pop('tenant', None)
        app.settings = settings_data
        duplicate = find_duplicate_for_social_app(
            company.id,
            app,
            exclude_company_oauth_client_id=mapping.id,
        )
        if duplicate is not None:
            return _oauth_duplicate_provider_response(duplicate.social_app_id)
        app.save()
        mapping.save()
        app.refresh_from_db()
        mapping.refresh_from_db()
        return Response(_oauth_social_app_payload(company, app, request=request))

    def delete(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            app = SocialApp.objects.get(pk=pk)
        except SocialApp.DoesNotExist:
            return Response({'error': 'SocialApp not found.'}, status=status.HTTP_404_NOT_FOUND)
        mapping = CompanyOAuthClient.objects.filter(company=company, social_app=app).first()
        foreign = _oauth_social_app_manage_response(
            company,
            app,
            exclude_client_pk=mapping.pk if mapping is not None else None,
        )
        if foreign:
            return foreign
        if not mapping:
            return Response(
                {'error': 'This SocialApp is not mapped to the current company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        blocked = _login_lockout_response(company, removed_client_ids=(mapping.pk,))
        if blocked:
            return blocked
        app.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
    ),
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
        request=ShellUIAdminOAuthClientUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_oauth_clients'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-clients'],
    ),
)
class ShellUIAdminOAuthClientDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyOAuthClient.objects.get(pk=pk, company=company)
        except CompanyOAuthClient.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(_oauth_client_payload(row))

    def put(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        try:
            row = CompanyOAuthClient.objects.get(pk=pk, company=company)
        except CompanyOAuthClient.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        serializer = ShellUIAdminOAuthClientUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        if 'social_app_id' in validated:
            enabled = set(_supported_oauth_providers())
            try:
                social_app = SocialApp.objects.get(pk=validated['social_app_id'])
            except SocialApp.DoesNotExist:
                return Response({'error': 'SocialApp not found.'}, status=status.HTTP_400_BAD_REQUEST)
            if social_app_catalog_slug(social_app) not in enabled:
                return Response(
                    {'error': f"Provider '{social_app.provider}' is not supported."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            link_error = _oauth_social_app_link_response(
                company,
                social_app,
                exclude_client_pk=row.pk,
            )
            if link_error:
                return link_error
            if not str(social_app.client_id).strip() or not str(social_app.secret).strip():
                return Response(
                    {'error': 'Selected SocialApp is missing client_id or secret.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            row.social_app = social_app
        if 'is_active' in validated:
            if not validated['is_active']:
                blocked = _login_lockout_response(company, removed_client_ids=(row.pk,))
                if blocked:
                    return blocked
            row.is_active = validated['is_active']
        try:
            row.save()
        except IntegrityError:
            return Response(
                {'error': 'This SocialApp is already mapped for this company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        row.refresh_from_db()
        return Response(_oauth_client_payload(row))

    def delete(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyOAuthClient.objects.get(pk=pk, company=company)
        except CompanyOAuthClient.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        blocked = _login_lockout_response(company, removed_client_ids=(row.pk,))
        if blocked:
            return blocked
        row.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


def _oauth_redirect_payload(row: CompanyOAuthRedirect) -> dict:
    return {
        'id': row.id,
        'base_url': row.base_url,
        'label': row.label or '',
        'source': row.source or CompanyOAuthRedirect.SOURCE_MANUAL,
        'is_active': bool(row.is_active),
        'created_at': row.created_at.isoformat() if row.created_at else None,
    }


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
        request=ShellUIAdminOAuthRedirectCreateSerializer,
    ),
)
class ShellUIAdminOAuthRedirectListView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        rows = CompanyOAuthRedirect.objects.filter(company=company).order_by('id')
        return Response([_oauth_redirect_payload(r) for r in rows])

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIAdminOAuthRedirectCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        stored, nerr = normalize_allowlist_origin(validated['base_url'])
        if nerr or not stored:
            return Response({'error': nerr or 'Invalid base_url.'}, status=status.HTTP_400_BAD_REQUEST)
        try:
            row = CompanyOAuthRedirect.objects.create(
                company=company,
                base_url=stored,
                label=str(validated.get('label') or '').strip()[:150],
                source=str(validated.get('source') or CompanyOAuthRedirect.SOURCE_MANUAL),
                is_active=bool(validated.get('is_active', True)),
            )
        except IntegrityError:
            return Response(
                {'error': 'This origin is already on the allowlist for this company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(_oauth_redirect_payload(row), status=status.HTTP_201_CREATED)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
    ),
    patch=extend_schema(
        **mcp_extend_schema_kwargs('identity_update_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
        request=ShellUIAdminOAuthRedirectUpdateSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
    ),
)
class ShellUIAdminOAuthRedirectDetailView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyOAuthRedirect.objects.get(pk=pk, company=company)
        except CompanyOAuthRedirect.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(_oauth_redirect_payload(row))

    def patch(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        try:
            row = CompanyOAuthRedirect.objects.get(pk=pk, company=company)
        except CompanyOAuthRedirect.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        serializer = ShellUIAdminOAuthRedirectUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        if 'base_url' in validated:
            stored, nerr = normalize_allowlist_origin(validated['base_url'])
            if nerr or not stored:
                return Response({'error': nerr or 'Invalid base_url.'}, status=status.HTTP_400_BAD_REQUEST)
            row.base_url = stored
        if 'label' in validated:
            row.label = str(validated.get('label') or '').strip()[:150]
        if 'is_active' in validated:
            row.is_active = bool(validated['is_active'])
        try:
            row.save()
        except IntegrityError:
            return Response(
                {'error': 'This origin is already on the allowlist for this company.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        row.refresh_from_db()
        return Response(_oauth_redirect_payload(row))

    def delete(self, request, pk):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyOAuthRedirect.objects.get(pk=pk, company=company)
        except CompanyOAuthRedirect.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        row.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema_view(
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_hosting_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
        request=ShellUIHostingOAuthRedirectSyncSerializer,
    ),
    delete=extend_schema(
        **mcp_extend_schema_kwargs('identity_delete_hosting_oauth_redirects'),
        responses={**ADMIN_API_ERRORS},
        tags=['oauth-redirects'],
        request=ShellUIHostingOAuthRedirectDeleteSerializer,
    ),
)
class ShellUIHostingOAuthRedirectSyncView(APIView):
    """
    Hosting-service forwards the caller's identity JWT after create/delete of a preview site.
    Only staff or company owners may upsert/delete ``source=hosting`` origins for their company.
    """

    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def put(self, request):
        from apps.companies.redirect_allowlist import normalize_allowlist_origin

        _actor, company, err = _require_enabled_company_member(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIHostingOAuthRedirectSyncSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        origin, nerr = normalize_allowlist_origin(validated['base_url'])
        if nerr or not origin:
            return Response({'error': nerr or 'Invalid base_url.'}, status=status.HTTP_400_BAD_REQUEST)
        label = str(validated.get('label') or '').strip()[:150]
        row, created = CompanyOAuthRedirect.objects.get_or_create(
            company=company,
            base_url=origin,
            defaults={
                'label': label,
                'source': CompanyOAuthRedirect.SOURCE_HOSTING,
                'is_active': True,
            },
        )
        if not created:
            row.label = label or row.label
            row.source = CompanyOAuthRedirect.SOURCE_HOSTING
            row.is_active = True
            row.save(update_fields=['label', 'source', 'is_active'])
        return Response(
            _oauth_redirect_payload(row),
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    def delete(self, request):
        from apps.companies.redirect_allowlist import normalize_allowlist_origin

        _actor, company, err = _require_enabled_company_member(request)
        if err:
            return err
        serializer = ShellUIHostingOAuthRedirectDeleteSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        validated = serializer.validated_data
        origin, nerr = normalize_allowlist_origin(validated['base_url'])
        if nerr or not origin:
            return Response({'error': nerr or 'Invalid base_url.'}, status=status.HTTP_400_BAD_REQUEST)
        CompanyOAuthRedirect.objects.filter(
            company=company,
            base_url=origin,
            source=CompanyOAuthRedirect.SOURCE_HOSTING,
        ).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_personal_access_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['personal-access-tokens'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_personal_access_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['personal-access-tokens'],
        request=ShellUIPersonalAccessTokenCreateSerializer,
    ),
)
@rate_limit('pat', identity=lambda request: str(getattr(getattr(request, 'user', None), 'pk', '') or ''))
class ShellUIPersonalAccessTokenListCreateView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        user, company, err = _require_authenticated_company_member(request)
        if err:
            return err
        qs = PersonalAccessToken.objects.filter(company=company, user=user).order_by('-created_at')
        return Response({'results': [_personal_access_token_row(t) for t in qs]})

    def post(self, request):
        user, company, err = _require_authenticated_company_member(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIPersonalAccessTokenCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        read_only = bool(serializer.validated_data.get('read_only'))
        name = serializer.validated_data.get('name') or ''
        row, access_token_str = _issue_personal_access_token(
            user,
            company,
            read_only=read_only,
            name=name,
            app_id=serializer.validated_data.get('app_id') or None,
        )
        return Response(
            _personal_access_token_row(row, include_access_token=access_token_str),
            status=status.HTTP_201_CREATED,
        )


@extend_schema_view(
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_revoke_personal_access_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['personal-access-tokens'],
    ),
)
@rate_limit('pat', identity=lambda request: str(getattr(getattr(request, 'user', None), 'pk', '') or ''))
class ShellUIPersonalAccessTokenRevokeView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def post(self, request, key_id):
        user, company, err = _require_authenticated_company_member(request)
        if err:
            return err
        try:
            row = PersonalAccessToken.objects.get(pk=key_id, company=company, user=user)
        except PersonalAccessToken.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        if row.revoked_at is not None:
            return Response({'error': 'Already revoked.'}, status=status.HTTP_400_BAD_REQUEST)
        row.revoked_at = datetime.now(timezone.utc)
        row.save(update_fields=['revoked_at'])
        return Response(_personal_access_token_row(row))


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_scim_status'),
        responses={**ADMIN_API_ERRORS},
        tags=['scim'],
    ),
)
class ShellUIAdminScimStatusView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        return Response(_scim_status_payload(request, company))


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_list_scim_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['scim'],
    ),
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_create_scim_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['scim'],
        request=ShellUIAdminScimTokenCreateSerializer,
    ),
)
class ShellUIAdminScimTokenListCreateView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        qs = CompanyScimToken.objects.filter(company=company).order_by('-created_at')
        return Response({'results': [_scim_token_row(t) for t in qs]})

    def post(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        if not getattr(settings, 'SCIM_ENABLED', True):
            return Response(
                {'error': 'SCIM is not enabled on this identity deployment.'},
                status=status.HTTP_403_FORBIDDEN,
            )
        serializer = ShellUIAdminScimTokenCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        name = str(serializer.validated_data.get('name') or '').strip()[:200]
        raw, prefix, digest = generate_scim_token()
        row = CompanyScimToken.objects.create(
            company=company,
            token_prefix=prefix,
            token_hash=digest,
            name=name,
        )
        from apps.actions.token_hooks import emit_scim_token_created

        emit_scim_token_created(company, row)
        return Response(
            _scim_token_row(row, include_token=raw),
            status=status.HTTP_201_CREATED,
        )


@extend_schema_view(
    post=extend_schema(
        **mcp_extend_schema_kwargs('identity_revoke_scim_tokens'),
        responses={**ADMIN_API_ERRORS},
        tags=['scim'],
    ),
)
class ShellUIAdminScimTokenRevokeView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer

    def post(self, request, token_id):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        try:
            row = CompanyScimToken.objects.get(pk=token_id, company=company)
        except CompanyScimToken.DoesNotExist:
            return Response({'error': 'Not found.'}, status=status.HTTP_404_NOT_FOUND)
        if row.revoked_at is None:
            row.revoked_at = datetime.now(timezone.utc)
            row.save(update_fields=['revoked_at'])
            from apps.actions.token_hooks import emit_scim_token_revoked

            emit_scim_token_revoked(company, row)
        return Response(_scim_token_row(row))


@extend_schema_view(
    get=extend_schema(
        **mcp_extend_schema_kwargs('identity_get_auth_methods'),
        responses={**ADMIN_API_ERRORS},
        tags=['auth-admin'],
    ),
    patch=extend_schema(
        **mcp_extend_schema_kwargs('identity_update_auth_methods'),
        responses={**ADMIN_API_ERRORS},
        tags=['auth-admin'],
        request=ShellUIAdminAuthMethodsUpdateSerializer,
    ),
    put=extend_schema(
        **mcp_extend_schema_kwargs('identity_replace_auth_methods'),
        responses={**ADMIN_API_ERRORS},
        tags=['auth-admin'],
        request=ShellUIAdminAuthMethodsUpdateSerializer,
    ),
)
class ShellUIAdminAuthMethodsView(APIView):
    permission_classes = [ShellUIPermission]
    serializer_class = ShellUIOpenAPISerializer
    schema_patch_keeps_required = True

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        return Response(_auth_methods_admin_payload(company))

    def _update(self, request):
        _actor, company, err = _require_staff_or_company_owner(request)
        if err:
            return err
        refused = _agent_cannot_change_signin_or_credentials_response(request)
        if refused is not None:
            return refused
        serializer = ShellUIAdminAuthMethodsUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if 'enable_magic_link' not in serializer.validated_data:
            return Response(
                {'error': 'Provide enable_magic_link (boolean).'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        enable_magic_link = bool(serializer.validated_data['enable_magic_link'])
        blocked = _login_lockout_response(company, enable_magic_link=enable_magic_link)
        if blocked:
            return blocked
        company.enable_magic_link = enable_magic_link
        company.save(update_fields=['enable_magic_link'])
        return Response(_auth_methods_admin_payload(company))

    def patch(self, request):
        return self._update(request)

    def put(self, request):
        return self._update(request)


def _require_staff_or_company_owner_metrics(request):
    """Like `_require_staff_or_company_owner`, with company scope taken from the Bearer token only."""
    user = _authenticate_bearer_user(request)
    if not user:
        return None, None, Response({'error': 'Unauthorized'}, status=status.HTTP_401_UNAUTHORIZED)
    company, cerr = _company_from_bearer_token_only(request, user=user)
    if cerr:
        return None, None, cerr
    if user.is_staff:
        return user, company, None
    if not _is_user_company_owner(user, company):
        return None, None, Response({'error': 'Forbidden'}, status=status.HTTP_403_FORBIDDEN)
    if not is_company_access_enabled(company, user):
        return None, None, Response(
            {'error': 'Company access is disabled for this user.'},
            status=status.HTTP_403_FORBIDDEN,
        )
    return user, company, None


@extend_schema_view(
    get=extend_schema(
        tags=['stats'],
        operation_id='api_v1_stats_retrieve',
        summary='Company user and sign-in statistics',
        description=(
            'Returns JSON user counts, active-user windows, and per-provider sign-in totals '
            'for the company carried by the caller access token. Requires a staff user or a '
            'company owner with access enabled.'
        ),
        responses={
            200: ShellUIAdminStatsSerializer,
            400: OpenApiResponse(description='Missing company_id in token or unexpected query override.'),
            401: OpenApiResponse(description='Missing or invalid Bearer token.'),
            403: OpenApiResponse(description='Forbidden (not staff or company owner, or access disabled).'),
            404: OpenApiResponse(description='Company not found.'),
        },
    ),
)
class ShellUIAdminStatsView(APIView):
    permission_classes = [ShellUIPermission]

    def get(self, request):
        _actor, company, err = _require_staff_or_company_owner_metrics(request)
        if err:
            return err
        return Response(auth_metrics.company_stats_snapshot(company))
