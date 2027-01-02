"""Bearer authentication and company membership checks."""

from rest_framework import status
from rest_framework.response import Response
from rest_framework_simplejwt.exceptions import (
    InvalidToken,
    TokenError,
)

from apps.companies.access import is_company_access_enabled
from apps.companies.models import Company

from ..authentication import ShellUIJWTAuthentication

from .common import User


def _is_user_company_owner(user: User, company: Company) -> bool:
    return company.owners.filter(pk=user.pk).exists()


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
