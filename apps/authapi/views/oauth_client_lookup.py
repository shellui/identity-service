"""Company OAuth client lookup for login and admin."""

from allauth.socialaccount.models import SocialApp

from apps.companies.models import (
    Company,
    CompanyOAuthClient,
)

from ..oauth import social_app_catalog_slug
from ..provider_registry import (
    resolve_catalog_slug,
    supported_oauth_provider_slugs,
)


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
