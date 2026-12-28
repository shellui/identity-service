"""Current user profile and preferences."""

from django.core.cache import cache

from drf_spectacular.utils import (
    OpenApiResponse,
    extend_schema,
    extend_schema_view,
)
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.actions.user_hooks import (
    emit_user_updated_if_changed,
    profile_snapshot,
)

from ..account_lifecycle import delete_user_for_company
from ..models import UserPreference
from ..permissions import ShellUIPermission
from ..refresh_sessions import (
    denylist_access_jti,
    revoke_refresh_by_jti,
)
from ..self_service_delete import check_self_service_account_delete_allowed
from ..serializers import (
    ShellUIOpenAPISerializer,
    ShellUIUserDeleteSerializer,
    ShellUIUserProfileUpdateSerializer,
    UserPreferenceSerializer,
)
from ..tokens import ShellUIRefreshToken

from .common import (
    User,
    _SHELLUI_JWT_PRIVILEGED_METADATA_KEYS,
)
from .access import (
    _authenticate_bearer_user,
    _is_user_company_owner,
    _required_company_from_request,
)
from .user_helpers import (
    _apply_display_name,
    _enrich_user_metadata_avatar,
    _last_seen_at_for_user,
    _user_group_names,
    _user_preferences_payload,
)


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
        user = (
            User.objects.select_related('activity', 'preference')
            .prefetch_related('socialaccount_set')
            .get(pk=user.pk)
        )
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
