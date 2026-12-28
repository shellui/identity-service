"""Shared constants and the admin-only user field guard."""

import logging

from django.contrib.auth import get_user_model

from rest_framework import status
from rest_framework.response import Response

User = get_user_model()

logger = logging.getLogger('apps.authapi.views')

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
