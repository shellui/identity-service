---
description: The JWT access, refresh, and personal access tokens issued by identity-service, their claims, and how other services verify them with JWKS.
---

# JWT and JWKS

identity-service issues JWT access tokens, refresh tokens, and personal access tokens (PATs). In production they are signed with RS256, and other services verify them with the public keys at `/.well-known/jwks.json`, without sharing `SECRET_KEY`.

## Tokens

| Token | Default lifetime | Variable |
| --- | --- | --- |
| Access token | 5 minutes | `JWT_ACCESS_TOKEN_LIFETIME` |
| Refresh token | 7 days, rotated on every refresh | `JWT_REFRESH_TOKEN_LIFETIME` |
| Personal access token | 30 days | `PERSONAL_ACCESS_TOKEN_LIFETIME` |
| App token | 5 minutes, at most 15 | `APP_TOKEN_LIFETIME` |

### Claims

Besides the standard claims (`iss`, `aud`, `exp`, `iat`, `jti`, and `user_id`), access tokens carry:

| Claim | Content |
| --- | --- |
| `sub` | The user id as text, equal to `user_id`, on every role |
| `role` | `authenticated`, for [Supabase](supabase.md). Never on refresh tokens |
| `email` | The user's email |
| `email_verified` | Session tokens only. `true` when a magic link, or a provider that verifies emails, proved the current address. `false` otherwise |
| `company_id` | The company the token is for. A token is valid for one company only |
| `user_metadata` | `name`, `full_name`, `avatar_url`, `is_staff`, `is_company_owner`, `shelluiPreferences`, and `groups` |
| `app_metadata` | `provider`: how the user signed in (`google`, `magic_link`, `personal_access_token`, …) |
| `auth_time` | When the user last signed in. A refresh keeps the original value |
| `pat_id`, `pat_ro` | PATs only: the token ID and the read-only flag. New tokens do not include `pat_agm` |

### Which token carries what

The `aud`, `role` and `token_type` claims tell the token kinds apart:

| Token | `aud` | `role` | `token_type` |
| --- | --- | --- | --- |
| Shell session access token (sign-in, refresh, CLI device login, regional exchange) | `JWT_AUDIENCE` | `authenticated` | `access` |
| App token from `POST /api/v1/app-token` | `app:` + app id | `authenticated` | `app_access` |
| Personal access token | `JWT_AUDIENCE` | `authenticated` | `access` |
| Personal access token bound to an app | `app:` + app id | `authenticated` | `app_access` |
| MCP agent token | MCP resource URL | none | `access` |
| Refresh token | `JWT_AUDIENCE` | none | `refresh` |

`aud` is always a single string. `JWT_ROLE_ON_SESSION_TOKENS_DISABLED=true` leaves `role` off shell session tokens. Shellui services verify the signature, issuer and `aud` against `JWT_AUDIENCE`, so they refuse app tokens because of the audience. Storage and SaaS also require `token_type` `access`. Marketplace and the AI global MCP route refuse a `token_type` that is present and is not `access`. The AI global MCP route checks `aud` against `GLOBAL_IDENTITY_AUDIENCE` (default `shellui`), not `IDENTITY_AUDIENCE`. Hosting refuses refresh tokens only. Email and the other AI routes check the audience and do not look at `token_type`. Keep `IDENTITY_AUDIENCE` set on every service.

## App tokens

`POST /api/v1/app-token` returns a token for one app. The shell calls it with its session token and passes the result to that app's frame, for example for a Supabase project ([Use Shellui tokens with Supabase](supabase.md)). In this request, `ACCESS_TOKEN` holds a shell session access token:

```bash
curl -X POST https://auth.example.com/api/v1/app-token \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"app_id": "acme/kanban"}'
```

The response follows the RFC 8693 token exchange shape:

```json
{
  "access_token": "…",
  "token_type": "Bearer",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "audience": "app:acme/kanban",
  "expires_in": 300,
  "expires_at": 1765300000
}
```

The endpoint follows these rules:

- **Bearer**: a shell session access token with a live session. Personal access tokens, agent tokens, refresh tokens and app tokens get **401**
- **`app_id`**: lowercase letters, digits and hyphens, with at most one `/`, up to 80 characters. Anything else gets **400** `invalid_app_id`. identity-service does not check that the app is installed: each app backend checks its own entitlements
- **Claims**: `sub`, `role`, `email`, `company_id`, `user_metadata` (`name`, `full_name`, `is_company_owner`, `groups`), `user_id` and the standard claims (`iss`, `aud`, `exp`, `iat`, `jti`, `token_type`). No `app_metadata`, `auth_time` or `sid`, no avatar, preferences or staff flag
- **Limits**: 120 requests per minute per user (`AUTH_RATE_LIMIT_APP_TOKEN`). `APP_TOKENS_ENABLED=false` answers **404**

A personal access token can be bound to an app too: send `app_id` to `POST /api/v1/personal-access-tokens`.

## Discovery document

`GET /.well-known/openid-configuration` answers on every [instance role](instance-roles.md). On global it describes the OpenID Provider. On region and standalone it is built from the RFC 8414 document at `/.well-known/oauth-authorization-server`, plus `jwks_uri`, so token verifiers such as Supabase find the keys. `issuer` equals the token `iss`. Set `OIDC_DISCOVERY_ENABLED=false` to stop serving it on region and standalone.

### Groups claim

`user_metadata.groups` is the sorted list of the user's effective group names (`display_name`) in the token's company. It includes groups where the user is a direct member, plus every parent group reached through nested [SCIM](scim.md) groups. `GET /api/v1/user` returns the same list.

Services that authorize on groups can read this claim directly: membership is already transitive. SCIM user resources list direct memberships only.

## Agent access tokens

MCP agent access tokens are RS256 JWTs from the same issuer. Verifiers use this JWKS. `sub` is `agent:{uuid}` and `aud` is the MCP resource URL. When the agent has an owner user, the token includes `owner_user_id`, a JSON integer equal to that user's regional id (`Agent.created_by_id`). Personal tokens, OAuth tokens, device-login tokens, refreshed access tokens, token-exchange tokens, and downstream tokens minted for ai-service follow that rule. An agent with no owner user omits the claim. The claim is never JSON null. The rest of the agent claim set is in [MCP and agents](mcp-and-agents.md#agent-jwt-claims).

The Shellui CLI device grant issues an app session, not an agent token. That session does not carry `owner_user_id`. See [CLI device login](cli-device-login.md).

## JWKS endpoint

`GET /.well-known/jwks.json` is public and cached for 15 minutes (`Cache-Control: public, max-age=900`):

```bash
curl -s https://auth.example.com/.well-known/jwks.json | jq .
```

```json
{
  "keys": [
    {
      "kty": "RSA",
      "use": "sig",
      "alg": "RS256",
      "kid": "your_key_id",
      "n": "…",
      "e": "AQAB"
    }
  ]
}
```

Tokens have a `kid` header that matches the active signing key. During a [key rotation](#rotate-the-signing-key), the endpoint lists the next key before it signs, and the previous key until old tokens expire.

## Verify a token

1. Fetch `/.well-known/jwks.json` and cache it for 15 minutes.
2. Read `alg` (expect `RS256`) and `kid` from the JWT header.
3. Pick the JWK with the same `kid`, or try each RSA key when there is no `kid`.
4. Check the signature, `exp`, `iss`, `aud`, and the claims your service needs, such as `company_id`.

With [PyJWT](https://pyjwt.readthedocs.io/):

```python
import jwt
from jwt import PyJWKClient

jwks_client = PyJWKClient("https://auth.example.com/.well-known/jwks.json")

token = "your_access_token_here"
signing_key = jwks_client.get_signing_key_from_jwt(token)
payload = jwt.decode(
    token,
    signing_key.key,
    algorithms=["RS256"],
    audience="shellui",
    issuer="https://auth.example.com",
)
```

In JavaScript, [jose](https://github.com/panva/jose) does the same with `createRemoteJWKSet`.

## Configure signing

With `DEBUG=false`, identity-service refuses to start without an RSA private key, an issuer, and an audience.

| Variable | Required | Description |
| --- | --- | --- |
| `JWT_PRIVATE_KEY` | Production | PEM RSA private key. Use `\n` for newlines in `.env` |
| `JWT_ISSUER` | Production | `iss` claim, for example `https://auth.example.com` |
| `JWT_AUDIENCE` | Production | `aud` claim, for example `shellui` |
| `JWT_PUBLIC_KEY` | No | PEM public key. Derived from the private key when unset |
| `JWT_KEY_ID` | No | `kid`. Defaults to the RFC 7638 JWK thumbprint |
| `JWT_PREVIOUS_PUBLIC_KEY` | No | Previous public key during a rotation, still published in JWKS |
| `JWT_PREVIOUS_KEY_ID` | No | `kid` of the previous key. Derived when unset |
| `JWT_NEXT_PUBLIC_KEY` | No | Next public key, published in JWKS before it signs |
| `JWT_NEXT_KEY_ID` | No | `kid` of the next key. Derived when unset |
| `JWT_ACCEPT_HS256_LEGACY` | No | `false` once RS256 is set. `true` with `DEBUG=false` fails startup (`authapi.E006`) |

Generate a key with `uv run python manage.py generate_jwt_keys`, or with Docker as shown in [Run identity-service](getting-started.md#deploy-to-production). The key is 3072-bit RSA by default (2048 bits minimum).

`SECRET_KEY` is still required for Django sessions and CSRF, but it does not sign JWTs once `JWT_PRIVATE_KEY` is set. Never share it with services that verify tokens.

### Paste the key into Coolify or a secret store

`generate_jwt_keys` prints a quoted `.env` line. In Coolify or any secret UI, paste only the PEM value, not `JWT_PRIVATE_KEY="…"`:

```text
-----BEGIN PRIVATE KEY-----
MIIE…
-----END PRIVATE KEY-----
```

The same text with literal `\n` instead of line breaks also works, as long as there are no surrounding quotes. With the quotes, the key fails to load with `InvalidByte(0, 92)`.

### Local development

With `DEBUG=true` and no `JWT_PRIVATE_KEY`, tokens are signed with HS256 and `SECRET_KEY`, and the JWKS endpoint returns `{"keys":[]}`. To test RS256 locally, set `JWT_PRIVATE_KEY` as in production.

## Rotate the signing key

Verifiers cache the JWKS: 15 minutes by default, and up to 30 minutes for Supabase. Publish the new key before it signs, so no verifier sees a `kid` it does not know:

1. Generate a new key with `generate_jwt_keys`.
2. Set its public key as `JWT_NEXT_PUBLIC_KEY`, and `JWT_NEXT_KEY_ID` if you use a custom `kid`. Deploy. JWKS lists the next key, and tokens are still signed with the current key.
3. Wait at least 1 hour.
4. Move the current public key to `JWT_PREVIOUS_PUBLIC_KEY`, and its `kid` to `JWT_PREVIOUS_KEY_ID` if you set a custom one.
5. Set the new private key as `JWT_PRIVATE_KEY`, update `JWT_KEY_ID` if you use a custom `kid`, and remove the `JWT_NEXT_*` variables. Deploy. New tokens use the new key, and JWKS lists both keys.
6. Wait until every token signed with the old key has expired: the longest of `PERSONAL_ACCESS_TOKEN_LIFETIME` (30 days by default) and `JWT_REFRESH_TOKEN_LIFETIME` (7 days).
7. Remove the `JWT_PREVIOUS_*` variables. Leave `JWT_ACCEPT_HS256_LEGACY` unset or `false`. Production refuses `true`.

An emergency rotation after a leak skips steps 2 and 3. Verifiers that cache the JWKS refuse new tokens until they fetch it again.

## Security notes

- Keep `JWT_PRIVATE_KEY` in a secret manager or a mounted file, and never commit it
- JWKS publishes public keys only, which is expected
- Verifiers should always check `iss` and `aud`
- Do not set `JWT_ACCEPT_HS256_LEGACY=true` when `DEBUG=false`. The deploy check rejects it (`authapi.E006`)

## Related

- [Metrics and access tokens](metrics.md): personal access tokens
- [Use Shellui tokens with Supabase](supabase.md): app tokens and RLS policies
- [OAuth login](oauth-login.md): how tokens reach the shell
- [Security hardening](security-hardening.md)
