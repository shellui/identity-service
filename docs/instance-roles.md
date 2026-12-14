---
description: Run identity-service on its own, as an OpenID Provider, or as a relying party that trusts the global identity server.
---

# Instance roles

`SHELLUI_INSTANCE_ROLE` selects how this process behaves. Leave it unset and identity-service is a standalone deployment: sign-in, tokens, SCIM, SAML, and webhooks stay as they are, and the endpoints on this page answer **404**. The exception is `/.well-known/openid-configuration`: every role serves it so token verifiers find the keys, see [JWT and JWKS](jwks.md#discovery-document).

| Value | Role |
| --- | --- |
| unset | Standalone. Nothing on this page is active |
| `global` | OpenID Provider. Other deployments can trust this issuer |
| `region` | Relying party. Trusts the global identity server for sign-in and user tokens. Agent tokens can use a second issuer |

Use a distinct `JWT_AUDIENCE` on each deployment, and do not copy `JWT_PRIVATE_KEY` or `SECRET_KEY` from one deployment to another. `SESSION_COOKIE_DOMAIN` and `CSRF_COOKIE_DOMAIN` stay unset, so session cookies are host-only.

## Provider (`global`)

The provider publishes an OpenID Connect discovery document. Most clients are silent: `prompt` must be `none`, and a missing browser session redirects back with `error=login_required`. There is no login page for those clients.

A confidential client whose `redirect_uris` include a path `/oauth/mcp/signin/complete` is the sign-in for ai-service global. The dev stack registers that client in `OIDC_CLIENTS` (from `IDENTITY_GLOBAL_OIDC_CLIENTS` in the stack env). JSON `shellui_account_required: true` marks the same kind of client when the redirect path is different. ai-service global calls this endpoint with `scope=openid email profile`, S256 PKCE, `state`, `nonce`, and no `prompt` (not `prompt=none`). Identity renders a sign-in page on this host. A browser that already has a provider session sees Continue as that account and Use another account. Otherwise the page asks for the Shellui account email and password. `prompt=login` always asks for the password. Staff accounts (`is_staff`, `is_superuser`, or `is_global_staff`) are refused and no code is issued. The person can choose Use another account. ai-service global redeems the code at `POST /oauth/token` with `client_secret_post` and the PKCE verifier. The page says ai.shellui.com/mcp is for Shellui accounts and points a region-only account at `https://<regional ai>/c/<company_id>/mcp`. `prompt=none` on that client stays silent: no page, and a staff session is `access_denied`. S256 PKCE is accepted when the client sends it. A successful password sign-in records the address as verified for the `id_token`.

| Endpoint | Purpose |
| --- | --- |
| `GET /.well-known/openid-configuration` | Discovery |
| `GET /oauth/authorize` | Authorization code request. Silent clients send `prompt=none`. The ai-global client omits `prompt`. `response_type=code`, scope includes `openid` |
| `POST /oauth/token` | Code exchange. `client_secret_basic` or `client_secret_post` |
| `GET` or `POST /oauth/userinfo` | Profile for the opaque access token |
| `GET /.well-known/jwks.json` | Signing keys, the same document API tokens use |

`id_token` and userinfo carry `sub`, `email`, and `email_verified`. `email_verified` is the boolean `true` only after a completed sign-in that proved the address (a magic link, or a provider that reported the address as verified). The tokens do not carry `is_staff` or `is_superuser`, except for [Django admin sign-in clients](#django-admin-sign-in-for-services). API access tokens carry `sub` on every role. In this role, `sub` is the same value as the `id_token`, and tokens also carry `email_verified`, which the dashboard reads before it lets an owner create a company.

A successful sign-in on the provider sets a host-only cookie, `shellui_op_session`, on the path `/oauth/`. It is not the Django session cookie. `POST /api/v1/logout` revokes the local session and tokens, then returns. Celery task `federation.send_backchannel_logout` POSTs a [back-channel logout](https://openid.net/specs/openid-connect-backchannel-1_0.html) token to each client's `backchannel_logout_uri`. The logout event object on that token is empty. A connection error or a timeout is retried after 1s, 2s, and 4s, then logged. A response that is not 2xx is a failure and is not retried. The task is queued before the provider session id list is cleared. When Redis is not configured, or the broker rejects the task, the request sends the token once, with no retry.

`GLOBAL_REGION_INTERNAL_URLS` is a comma-separated list of `public=internal` origins, for example `https://id.eu.shellui.com=http://identity-eu:8000`. Before the POST, identity rewrites a logout URI on a mapped origin to that internal base. The path and query stay. An unmapped URI is posted as configured. Staff-revoked logout uses the same map. A container cannot connect to its own public address (a hairpin), so a POST to `https://id.eu.shellui.com/oauth/backchannel-logout` on that host times out and the region session stays. The internal base is the region container. Client URIs in `OIDC_CLIENTS` stay `https` (`http` is accepted when `DEBUG=true`).

### Clients

`OIDC_CLIENTS` is a JSON list. Each object has `client_id`, `client_secret`, `redirect_uris`, and an optional `backchannel_logout_uri`. Optional `shellui_account_required` (JSON true or false) forces the sign-in page. Optional `shellui_staff_admin` (JSON true or false) marks a Django admin sign-in client, see below. A client cannot set both. A redirect path of `/oauth/mcp/signin/complete` does the same, which is how the dev stack registers ai-service global. Redirect and logout URLs must be `https` (`http` is accepted when `DEBUG=true`). An empty list means authorize rejects every client.

```json
[
  {
    "client_id": "relying-party",
    "client_secret": "replace-me",
    "redirect_uris": ["https://auth.example.net/oauth/upstream-callback"],
    "backchannel_logout_uri": "https://auth.example.net/oauth/backchannel-logout"
  },
  {
    "client_id": "ai-global",
    "client_secret": "replace-me",
    "redirect_uris": ["https://ai.shellui.com/oauth/mcp/signin/complete"]
  }
]
```

`OIDC_CORS_ALLOWED_ORIGINS` is a comma-separated list of origins. It applies to the OpenID and provisioning endpoints only. The Bearer API keeps `CORS_ALLOW_ALL_ORIGINS`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `OIDC_CLIENTS` | empty | Confidential clients |
| `OIDC_CORS_ALLOWED_ORIGINS` | empty | Browser origins for the OpenID endpoints |
| `OIDC_SESSION_TTL_SECONDS` | `43200` | Provider cookie lifetime |
| `OIDC_CODE_TTL_SECONDS` | `60` | Authorization code lifetime |
| `OIDC_ID_TOKEN_TTL_SECONDS` | `300` | `id_token` lifetime |
| `OIDC_BACKCHANNEL_TIMEOUT_SECONDS` | `3` | Logout POST timeout |
| `GLOBAL_REGION_INTERNAL_URLS` | empty | `public=internal` origins, comma-separated. Logout POSTs to the internal base. Path and query stay |

These webhook events are registered on every deployment and emitted only when the role is `global`. Other roles omit them from `GET /api/v1/events/types` and from webhook rules:

- `identity.federation.authorize.succeeded`
- `identity.federation.backchannel_logout.sent`

Payloads do not include tokens, authorization codes, or sign-in links.

### Django admin sign-in for services

Shellui services (saas, email, hosting, storage, ai) show **Connect with Shellui** on their Django admin sign-in page, through `shellui_django.admin_sso` 0.10.0 and later. Each service is one client in `OIDC_CLIENTS` with `"shellui_staff_admin": true`, its own secret, and its callback `https://<service host>/admin/sso/callback/`:

```json
{
  "client_id": "saas-admin",
  "client_secret": "replace-me",
  "redirect_uris": ["https://saas.example.com/admin/sso/callback/"],
  "backchannel_logout_uri": "https://saas.example.com/admin/sso/backchannel/",
  "shellui_staff_admin": true
}
```

These clients work in every instance role, standalone and region included. The other clients keep the rules above.

- `GET /oauth/authorize` needs S256 PKCE, `state` and `nonce`. `prompt=none` returns `login_required`, so there is no silent sign-in.
- The page asks for the email, password and authenticator code every time. It does not read or set `shellui_op_session`.
- Only `is_staff` or `is_superuser` accounts with a confirmed authenticator (`manage.py enroll_staff_totp`) get a code. A code is accepted once, and failures count toward the staff lockout (`STAFF_ADMIN_LOCKOUT_FAILURES`, `STAFF_ADMIN_LOCKOUT_SECONDS`) when `STAFF_ADMIN_LOGIN_HARDENED` is on.
- `POST /oauth/token` re-checks two things: the code carries `amr` with `otp`, and the account is still staff. It does not re-check the authenticator enrollment or the lockout; the code lives `OIDC_CODE_TTL_SECONDS` (60 s by default). The `id_token` adds `amr` (`["pwd", "otp"]`), `is_staff` and `is_superuser`.
- Every refusal shows the same message, so the page does not tell a wrong password from a locked or non-staff account.
- Each attempt is in the event log as `identity.auth.login.succeeded` or `identity.auth.login.failed` with provider `shellui_admin_sso`, unknown emails and locked accounts included. The failure reason (`unknown_account`, `locked`, `invalid_password`, `not_staff`, `no_authenticator`, `invalid_code`) is kept in the log only.

When staff access is removed, or the account is turned off, identity POSTs a back-channel logout to each service admin client's `backchannel_logout_uri` (`https://<service host>/admin/sso/backchannel/`). The body is form-encoded, one field `logout_token`, after the save commits. Identity retries a transient network error after 1s, 2s, and 4s, then logs it. The save stands. When Redis is configured, Celery task `federation.send_staff_revoked_logout` sends it. This runs in every instance role.

The token is RS256, signed with the identity key. `kid` is that key in `GET /.well-known/jwks.json`, the same key as the admin `id_token`. Claims:

- `iss` is `JWT_ISSUER` with no trailing slash. The service stores that value as `ADMIN_SSO_ISSUER`.
- `aud` is this client's `client_id`, as a string.
- `sub` is the identity user id, as a string.
- `iat` and `exp` are integers, 60s apart.
- `jti` is unique on each send.
- `events` is `{"http://schemas.openid.net/event/backchannel-logout": {"reason": "staff_revoked"}}`.
- There is no `nonce`. `sid` may be omitted.

Staff access means `is_staff` or `is_superuser`. The token goes out when that access goes from on to off, when `User.is_active` goes from on to off, and when a deleted account had staff access or a live session. A delete in that same transaction sends the token too. `QuerySet.update()` and raw SQL skip the signals: save the user, or enqueue `federation.send_staff_revoked_logout`. `POST /api/v1/logout` is unchanged: its event object stays empty, and that token does not turn the service admin off. Directory `is_active` is company membership (`CompanyMembership.is_enabled`), not `User.is_active`, and does not send `staff_revoked`.

Identity's own `/admin/` keeps its password and authenticator form, except in a region that sets `ADMIN_SSO_CLIENT_ID` (see [Django admin in a region](#django-admin-in-a-region)). Service settings are in `docs/admin-sso.md` of [shellui-django](https://github.com/shellui/django-commons).

## Relying party (`region`)

The relying party trusts one upstream identity provider from the environment for browser sign-in and user tokens. This is not a per-company OAuth application, and the company sign-in page does not grow a button for it. Global MCP agent tokens may pin a second issuer. That split is in [MCP and agents](mcp-and-agents.md).

| Variable | Purpose |
| --- | --- |
| `GLOBAL_ISSUER_URL` | Upstream issuer. Must match the upstream `iss` claim |
| `GLOBAL_JWKS` | Pinned JWKS JSON. Keys are not fetched from the network |
| `GLOBAL_CLIENT_ID` | Client id issued by the upstream provider |
| `GLOBAL_CLIENT_SECRET` | Matching client secret |
| `GLOBAL_REDIRECT_URI` | Optional. Defaults to `{JWT_ISSUER}/oauth/upstream-callback` |

`GET /oauth/silent-signin?company_id=&redirect_to=` starts the flow. `redirect_to` must pass the company allowlist. The browser is sent to the upstream authorize endpoint with `prompt=none` and S256 PKCE. `GET /oauth/upstream-callback` finishes it.

A local user is created or linked only when `email_verified` is the boolean `true`. The string `"true"` is rejected. The link is the upstream `iss` and `sub`. An existing local user is matched by that verified email. `is_staff` and `is_superuser` are never set here. Change those flags in Django admin only.

If the upstream redirect carries `error=login_required`, no account is created.

### Token exchange (region role)

A shell signed in to the global server gets a regional session without a browser redirect, using OAuth 2.0 Token Exchange (RFC 8693). It answers **404** unless the role is `region` and `GLOBAL_ISSUER_URL`, `GLOBAL_JWKS` and `GLOBAL_ACCESS_TOKEN_AUDIENCE` are set.

```
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<global access token>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&company_id=<regional company id>
```

Success (200, `Cache-Control: no-store`):

```json
{
  "access_token": "<regional access token>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 300,
  "expires_at": 1793000000,
  "refresh_token": "<regional refresh token>"
}
```

The refresh token works with the usual `POST /api/v1/token?grant_type=refresh_token`.

Checks on the subject token, all offline:

- RS256 only, signed by a key in `GLOBAL_JWKS` (matched by `kid`)
- `iss` equals `GLOBAL_ISSUER_URL`, `aud` equals `GLOBAL_ACCESS_TOKEN_AUDIENCE`, `exp` not passed
- `token_type` is `access` and the token carries a session id (`sid`). Refresh tokens and personal access tokens are refused
- `email_verified` is the boolean `true`
- `user_metadata.is_staff` is the boolean `false`, and no `is_staff`, `is_superuser`, or `is_global_staff` flag is set. Global staff are refused with `invalid_grant`: staff use local accounts on the region

The account is then linked exactly like the upstream silent sign-in (`iss` and `sub`, local staff accounts refused, new accounts never staff) and the company join rules apply as on any sign-in: an invite-only company refuses an account that has no membership.

Global MCP agent tokens use their own issuers. Agent exchange checks `iss`, `aud` (`GLOBAL_AGENT_ACCESS_TOKEN_AUDIENCE`), and `kid` against `GLOBAL_AGENT_ISSUER_URL` and `GLOBAL_AGENT_JWKS` (ai-service global). Whichever of those is empty falls back to `GLOBAL_ISSUER_URL` or `GLOBAL_JWKS`. An empty `GLOBAL_AGENT_JWKS` does not raise. `GLOBAL_AGENT_LEGACY_ISSUER_URL` and `GLOBAL_AGENT_LEGACY_JWKS` keep saas-service until cutover. An empty legacy issuer or an empty legacy JWKS adds nobody and does not raise. A token is checked only against the JWKS of its own `iss`. User token exchange still requires `GLOBAL_ISSUER_URL`, `GLOBAL_JWKS`, and `GLOBAL_ACCESS_TOKEN_AUDIENCE`, and it rejects every agent issuer. Agent exchange rejects the user issuer unless that issuer is the empty primary-pair fallback. The regional account link stays `GLOBAL_ISSUER_URL` plus `sub`. Revocation of a global agent stays on `POST /api/v1/provisioning/global-agents/revoke` (saas-service fan-out). Claim rules are in [MCP and agents](mcp-and-agents.md).

Errors follow RFC 6749: `invalid_request`, `invalid_target` (unknown `company_id`), `invalid_grant` (token or user refused, with `error_description`). An `Origin` that is not in `OIDC_CORS_ALLOWED_ORIGINS` gets **403**, and only those origins get CORS headers, so list every shell origin there (for example `https://dashboard.shellui.com`, and `http://localhost:4000` for local testing). Tokens are never logged.

The global access token is not checked against global session revocation. It lives for `JWT_ACCESS_TOKEN_LIFETIME` (5 minutes by default) on the global server.

### Provisioning API

The dashboard (shellui/saas-service) creates and manages regional companies here. Nothing else calls this API. It answers **404** unless the role is `region` and `PROVISIONING_PUBLIC_KEY`, `PROVISIONING_ISSUER` and `GLOBAL_ISSUER_URL` are set. Role `global` is the exception for silent invitations only: those two routes answer when `PROVISIONING_PUBLIC_KEY`, `PROVISIONING_ISSUER`, and `PROVISIONING_INVITATION_COMPANY_IDS` are set. Every other provisioning route stays **404** on global.

| Variable | Purpose |
| --- | --- |
| `PROVISIONING_PUBLIC_KEY` | Dashboard provisioning public key, PEM (literal `
` accepted). `manage.py setup` on saas-service prints it |
| `PROVISIONING_INVITATION_COMPANY_IDS` | Comma-separated company ids, default empty. Silent invitations accept a company in this list even when it has no `ProvisionedCompany` row. On identity-global, set this to the dashboard company (`1` on `https://id.shellui.com`) |
| `PROVISIONING_KEY_ID` | Optional. When set, the assertion `kid` must match (saas-service `PROVISIONING_KEY_ID`, default `dashboard-1`) |
| `PROVISIONING_ISSUER` | Must equal saas-service `PROVISIONING_ASSERTION_ISSUER` |
| `PROVISIONING_AUDIENCE` | Optional. Defaults to the host of `JWT_ISSUER`, for example `id.eu.shellui.com` |
| `PROVISIONING_DEFAULT_REDIRECTS` | Comma-separated origins added to every new company's redirect allowlist, for example the regional admin |

| Endpoint | Purpose |
| --- | --- |
| `POST /api/v1/provisioning/companies` | Create a company and its owner. **201** with the company, **409** with `id` when the `global_company_id` exists |
| `GET /api/v1/provisioning/companies?linked=shellui` | `{ "results": [...], "next": url or null }`, 200 per page, ordered by id |
| `GET /api/v1/provisioning/companies/{id}` | Company with `status`, `limits_version`, `access_mode`, `allowed_email_domains`, and owner subjects |
| `PATCH /api/v1/provisioning/companies/{id}` | `name`, `status` (`active` or `suspended`), `access_mode`, and `allowed_email_domains`, any combination |
| `POST /api/v1/provisioning/companies/{id}/invitations` | Silent invitation. No email is sent. See [Silent invitations](#silent-invitations) |
| `DELETE /api/v1/provisioning/companies/{id}/invitations/{email}` | Delete pending invitations for that email. Does not disable a member |
| `POST /api/v1/provisioning/companies/{id}/members` | Add a member. Body: `email`, `name`, `role` (`owner` or `staff`), `global_subject`, `email_verified`. See [Linking an existing account](#linking-an-existing-account) |
| `PATCH /api/v1/provisioning/companies/{id}/members/{global_subject}` | Body: `role` (`owner` or `staff`) |
| `DELETE /api/v1/provisioning/companies/{id}/members/{global_subject}` | Remove the member. Revokes that company's refresh sessions and personal access tokens |
| `POST /api/v1/provisioning/companies/{id}/transfer-ownership` | Body: `global_subject` (new owner) and `from_subject` (current owner, who becomes `staff`) |
| `PUT /api/v1/provisioning/companies/{id}/limits` | `{ "version", "limits" }`. An older version returns **409** `stale_version` |
| `DELETE /api/v1/provisioning/companies/{id}` | **202**, status `deleting`. Data is kept; nothing is removed by this call |

Every call sends `Authorization: Bearer <assertion>`, an RS256 JWT signed with the pinned key. Required claims: `iss`, `aud`, `sub`, `iat`, `exp` (at most 300 seconds after `iat`), `jti`, `scope` equal to `provisioning`, and a request binding: `htm` (method), `htu` (path with query) and `bh` (base64url SHA-256 of the exact body bytes). A reused `jti` returns **401** `assertion_replayed`. Writes need `Idempotency-Key`; the same key and request return the stored response, and the same key with a different request returns **409** `idempotency_conflict`. Errors are `{ "detail", "error_code" }`.

#### Linking an existing account

A person may already have a local account on the region with the invited email. Adding them keeps that account and its data, and links it to the global subject (`UpstreamAccount`), as "Connect with Shellui" does. The link is made only when both sides prove the address:

- The global side: the body carries `email_verified: true`. The dashboard sends it only for a signed-in account whose email is verified.
- The region side: this server saw the owner of the address prove it. That is a recorded verified sign-in (`VerifiedEmail`, written by a redeemed magic link or a provider that verifies emails), or a magic link sent to that address and redeemed by this same account (a link redeemed by another account on the address, or by an account since deleted, does not count; a password sign-in never does). An address a company identity provider asserted, or one an admin typed, proves nothing.

The link is written to the [event log](event-log.md) as `identity.user.linked`. Otherwise the call answers **409** with `error_code` `email_not_verified` (global side) or `regional_email_not_verified` (region side), and nothing is linked. An account already linked to another global subject answers `subject_mismatch`. A person who is already a member is promoted with role `owner` (**200**) and a staff invite answers `member_exists`. Adding an existing local account as staff carries no `email_verified`, so it answers `email_not_verified`.

Create body:

```json
{
  "global_company_id": "uuid from the dashboard",
  "name": "Acme",
  "plan": "free",
  "access_mode": "public",
  "allowed_email_domains": ["acme.com"],
  "owner": {"subject": "global sub", "email": "ada@acme.com", "email_verified": true, "name": "Ada"}
}
```

`access_mode` is `public`, `domain`, or `invite`. `allowed_email_domains` is a list of lowercase domains with no `@`. Domain mode needs at least one domain on create and on any later change that leaves the company in domain mode. Sign-in and join already use these fields: a domain company accepts a proved address on that list, and refuses the others.

#### Silent invitations

Use these routes when saas-service has already emailed a project invite and the company is invite-only (the global dashboard company, for example). They store a `CompanyInvitation` so the next sign-in with that verified email can join. They do not send mail, and they do not emit `identity.user.invited`.

The company must be a `ProvisionedCompany`, or its id must be in `PROVISIONING_INVITATION_COMPANY_IDS`. Any other id is **404** `not_found`. The allowlist does not open `/members` or the other provisioning routes. On role `global`, only these two routes are served, and only when that list is non-empty. The assertion, replay check, and `Idempotency-Key` are the same as on a region.

`POST /api/v1/provisioning/companies/{id}/invitations` body:

```json
{
  "email": "ada@acme.com",
  "role": "member",
  "expires_at": "2026-12-18T12:00:00+00:00"
}
```

`email` is required. It is stored lowercase. `role` is optional and must be `member` or `staff`. Both mean a non-owner member. `owner` and `admin` are refused (**400** `invalid_request`). Omit `role` to get `member`. Send `expires_at` (ISO-8601, with a timezone, in the future, at most 366 days out) or `ttl_seconds` (a positive integer, same cap), not both. Omit both and a new row expires 7 days after the call.

**201** when the pending row is new. **200** when a pending row for that email already exists. A repeat call with `expires_at` or `ttl_seconds` sets that expiry. A repeat call that omits both leaves an unexpired row unchanged, and sets a new 7 day expiry when the stored `expires_at` is already past. An invitation created in Shellui admin has an empty `expires_at` and does not expire. This route adds an expiry only when the body includes `expires_at` or `ttl_seconds`.

```json
{
  "id": 15,
  "email": "ada@acme.com",
  "role": "member",
  "status": "pending",
  "expires_at": "2026-12-18T12:00:00+00:00"
}
```

`invited_by` stays empty: there is no regional account behind the call. If someone with that email is already an enabled member, the response is **200** and no invitation is stored:

```json
{
  "email": "ada@acme.com",
  "role": "member",
  "status": "active"
}
```

`DELETE /api/v1/provisioning/companies/{id}/invitations/{email}` deletes pending rows for that company and email. The email is one path segment, stored lowercase (`Ada@Acme.com` and `ada@acme.com` are the same row). Accepted and revoked rows stay. An enabled membership stays enabled. The same call with nothing pending is still **200**:

```json
{
  "email": "ada@acme.com",
  "status": "withdrawn",
  "removed": 1
}
```

`removed` is `0` when no pending row was deleted. Writes still need `Idempotency-Key`. A pending invitation past `expires_at` is not accepted at sign-in. After the pending row is gone, invite-only sign-in returns `access_pending` unless a newer rule applies (a revoked row still returns `invitation_revoked`).

The owner is linked by the global subject (`GLOBAL_ISSUER_URL` and `owner.subject`). Without a link, an existing user with the same email is linked, and otherwise a new user is created. `owner.email_verified` must be the boolean `true` (**403** `email_not_verified` otherwise). An existing `is_staff` or `is_superuser` account is refused (**409** `user_is_staff`). This API never sets those flags.

Members use the same link. `role` `owner` is a company owner. `role` `staff` is a member who is not an owner. It does not set Django `is_staff`. Removing or demoting the last owner returns **409** `last_owner`. Removing a member revokes that person's refresh sessions and personal access tokens for this company only. Transfer makes `global_subject` an owner and changes `from_subject` from owner to `staff`.

`GET /api/v1/companies/{id}/plan` returns `{ "company_id", "limits", "limits_version", "status" }` to a member of that company, for regional services. Suspension keeps hosted sites online; services read `status` to lock the admin and deploys.

### Back-channel logout

`POST /oauth/backchannel-logout` accepts `logout_token` (form or JSON). The token must use RS256, the pinned key, `aud` equal to `GLOBAL_CLIENT_ID`, and the back-channel logout event. A `nonce` is rejected. A repeated `jti` is rejected. A known `sub` has its refresh sessions revoked. The response is **200** when the token is valid, including when the subject is unknown here.

### Production startup

With `DEBUG=false` and `SHELLUI_INSTANCE_ROLE=region`, the process refuses to start when any of these still use a built-in host:

- `EMAIL_SERVICE_URL` host is `email.shellui.com`
- `CSRF_TRUSTED_ORIGINS` or `ALLOWED_HOSTS` contains `admin.shellui.com` or `email.shellui.com`

Set this deployment's own email service, allowed hosts, and trusted origins. `GLOBAL_ISSUER_URL`, `GLOBAL_JWKS`, `GLOBAL_CLIENT_ID`, `GLOBAL_CLIENT_SECRET`, and `JWT_ISSUER` are required in that same mode. `manage.py check --deploy` reports the same failures as `federation.E002`.

### Django admin in a region

A regional identity does not keep its own staff. Set `ADMIN_SSO_CLIENT_ID`, `ADMIN_SSO_CLIENT_SECRET` and, in production, `ADMIN_SSO_REDIRECT_URI` (`https://<this host>/admin/sso/callback/`), and `/admin/` signs staff in through the global identity with `shellui_django.admin_sso` 0.10.4 or later:

- `/admin/login/` shows Connect with Shellui and no password form. A password post is refused before any account is tried. `STAFF_ADMIN_LOGIN_HARDENED` and `enroll_staff_totp` do not apply while it is on.
- The issuer, for the authorize redirect and the `iss` check, is `GLOBAL_ISSUER_URL`. The keys are `GLOBAL_JWKS`. `ADMIN_SSO_ISSUER` and `ADMIN_SSO_JWKS` are not read.
- The code is redeemed at `GLOBAL_ISSUER_INTERNAL_URL` when it is set, as for the federation token call, and otherwise at `GLOBAL_ISSUER_URL`. On a host that cannot reach its own public global URL, set `GLOBAL_ISSUER_INTERNAL_URL`, or the callback fails and nobody can sign in. The global identity must accept that host name. The reverse path has the same limit: a container cannot connect to its own public address (a hairpin). Set `GLOBAL_REGION_INTERNAL_URLS` on the global identity so logout to this region uses the region container.
- The client is one entry in the global identity's `OIDC_CLIENTS` with `"shellui_staff_admin": true` and this callback, as for the services above. The global sign-in asks for the email, password and authenticator code every time, and only for an account that is `is_staff` or `is_superuser` there.
- The first sign-in creates a local admin user linked to the global `sub`, never to an email. Its username is `shellui-admin@<sub>`, which signup cannot produce. It has no password, and its email is cleared right after sign-in, so a regional sign-in or a SCIM match for the same address never finds it. Each sign-in copies `is_superuser` from global and keeps `is_staff` on. A global account without staff is refused and its linked user is turned off.
- Every page under `/admin/` needs a session made by that callback. A local `is_staff` account, an older session, or a session made any other way is signed out on its next `/admin/` request.
- The session lasts 1 hour (`ADMIN_SSO_SESSION_AGE`). Removing staff on global does not end an open session here: no `backchannel_logout_uri` is registered, so the user is turned off at the next sign-in or when the session expires, whichever comes first.
- Each sign-in is in the event log as `identity.auth.login.succeeded` with provider `shellui_admin_sso`.

A linked user that was turned off stays off when staff is granted again on global, and the sign-in says so. Turn it back on in the container, with the global user id as `<sub>`:

```bash
python manage.py shell -c "from django.contrib.auth import get_user_model; get_user_model().objects.filter(shellui_admin_sso__subject='<sub>').update(is_active=True)"
```

Without `ADMIN_SSO_CLIENT_ID` nothing changes. Setting it in another role stops the process at startup. If the global identity is down, the admin waits for it. The way out is to remove `ADMIN_SSO_CLIENT_ID` and redeploy: `/admin/login/` then asks for a password and an authenticator code again (`STAFF_ADMIN_LOGIN_HARDENED` is on by default when `DEBUG` is false, as in production), or run `manage.py` in the container. Keep one local superuser with an enrolled authenticator (`manage.py enroll_staff_totp`) for that, and turn the other local staff accounts off.
