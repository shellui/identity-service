"""Admin payloads and guards for OAuth clients and social apps."""

from allauth.socialaccount.models import SocialApp
from rest_framework import status
from rest_framework.response import Response

from apps.companies.models import (
    Company,
    CompanyOAuthClient,
)

from ..login_audit import oauth_provider_redirect_uri
from ..oauth import social_app_catalog_slug
from ..provider_registry import (
    resolve_catalog_slug,
    validate_extra_settings,
)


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
