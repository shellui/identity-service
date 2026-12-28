---
description: Steps to take when you upgrade identity-service, release by release, newest first.
---

# Upgrade notes

This page lists what you must change when you move to a newer identity-service release. Releases not listed here need no action beyond deploying the new image, which runs the database migrations on start. The full list of changes is in the [changelog](../CHANGELOG.md).

## Unreleased

The Prometheus scrape endpoints are removed. Dashboards that called them need to read OpenTelemetry metrics instead.

1. **Stop scraping `/api/v1/metrics` and `/api/v1/metrics/all`.** Both routes answer **404**. Set `OTEL_EXPORTER_OTLP_ENDPOINT` (and `OTEL_EXPORTER_OTLP_HEADERS` when the collector requires auth). Leave the endpoint empty to keep telemetry off. See [Metrics](metrics.md).
2. **Retarget scheduled-job alerts.** Instrument names use dots (`shellui.auth.scheduled.job.overdue` and the rest). See [Scheduled jobs](scheduled-jobs.md#opentelemetry-metrics).
3. **Stop sending `access_global_metrics: true` when you create a personal access token.** The API returns **400**. New tokens do not include `pat_agm`. Tokens that already have the claim still sign in. The claim is ignored. The database column stays.
4. **Remove `OAUTH_TOKEN_DELIVERY`.** The setting is unused. Sign-in always uses the one-time `shellui_auth_code` with PKCE.
5. **Send S256 PKCE on leftover JSON login.** `POST /api/v1/oauth/exchange`, `POST /api/v1/providers/<provider>/login/`, and `GET /api/v1/providers/<provider>/authorize/` require `code_challenge` and `code_challenge_method=S256` on every `redirect_uri`, including http(s). The two POST routes also require `code_verifier`.
6. **Send `code_verifier` on JSON `POST /api/v1/magic-link/verify`.** The browser form that the email opens still does not send the verifier. See [Magic link](magic-link.md).

`service.name` stays `identity-service` on identity-global and on a regional identity. Traces set `shellui.instance_role` to `global`, `region`, or `standalone`. Set `SHELLUI_REGION` when you want `cloud.region` and `OTEL_RESOURCE_ATTRIBUTES` does not already set it.

## Upgrade to 0.12.0

0.12.0 keeps accepting saas-service agent tokens while ai-service global becomes the issuer. A standalone install that does not exchange those tokens needs no new variables.

1. **Trust both agent issuers on a region.** Set `GLOBAL_AGENT_ISSUER_URL` and `GLOBAL_AGENT_JWKS` to ai-service global. Set `GLOBAL_AGENT_LEGACY_ISSUER_URL` and `GLOBAL_AGENT_LEGACY_JWKS` to the saas-service issuer until you stop accepting those tokens. An empty legacy issuer or an empty legacy JWKS adds no second issuer and does not raise. An empty primary pair still falls back to `GLOBAL_ISSUER_URL` and `GLOBAL_JWKS`.
2. **Advertise the global MCP URL.** Set `GLOBAL_MCP_URL` to `https://ai.shellui.com/mcp` in production. An empty value keeps the dashboard hint (`{DASHBOARD_PUBLIC_URL}/mcp` when that origin is set).
3. **Call the new provisioning routes with the same assertion.** Create and patch accept `access_mode` and `allowed_email_domains`. Domain mode needs at least one domain. `POST /api/v1/provisioning/companies/{id}/members` adds a member. `PATCH` and `DELETE` on `/api/v1/provisioning/companies/{id}/members/{global_subject}` change the role or remove the member. `POST /api/v1/provisioning/companies/{id}/transfer-ownership` transfers ownership. Writes still send the signed assertion and `Idempotency-Key`. Removing a member revokes that person's refresh sessions and personal access tokens for that company. The last owner cannot be removed or demoted.
4. **Set the Docker Hub overview secrets if you publish the image.** Image push still uses `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`. Set `DOCKERHUB_DESCRIPTION_USERNAME` and `DOCKERHUB_DESCRIPTION_TOKEN` to a personal access token (Read, Write, Delete, from an account with Admin on the repository) so the publish workflow can update the overview from `DOCKERHUB.md`. If those secrets are unset, the overview step is skipped and the image still publishes.

On identity-global, an authorize call from the ai-service global client without `prompt=none` shows a Shellui account sign-in page. Staff accounts are refused. Region-only accounts are told to use their region's company MCP URL.

## Upgrade to 0.9.0

Web and desktop session codes both require S256 PKCE. An http(s) `POST /api/v1/oauth/session` also requires `Origin` to match `redirect_to`. Shells that omitted `code_challenge` on `/api/v1/authorize` or `code_verifier` on the exchange need that change before this release (shellui 0.6.4 or later). See [OAuth login](oauth-login.md#pkce-for-every-session-code).

With `DEBUG=false`, session and CSRF cookies use the `__Host-` prefix and the CSRF cookie is HttpOnly. Generate `SECRET_KEY` (at least 50 characters). `JWT_ACCEPT_HS256_LEGACY=true` does not start.

Instance roles are off unless you set `SHELLUI_INSTANCE_ROLE`. A standalone deployment needs no change. A region in production must set its own email service URL and must not keep `email.shellui.com` or `admin.shellui.com` in `EMAIL_SERVICE_URL`, `ALLOWED_HOSTS`, or `CSRF_TRUSTED_ORIGINS`. See [Instance roles](instance-roles.md).

A region that the dashboard provisions sets `PROVISIONING_PUBLIC_KEY` (the dashboard's provisioning public key), `PROVISIONING_ISSUER`, and usually `PROVISIONING_DEFAULT_REDIRECTS` with the regional admin origin.

## Upgrade to 0.8.2

0.8.2 accepts a registered scheme's `-dev` variant when `DEBUG=true`. Owners and staff can turn the same variant on per company when `DEBUG=false`.

1. **Apply migration `companies.0030_company_allow_desktop_dev_scheme`.** It adds `allow_desktop_dev_scheme` (default false). With the flag off and `DEBUG=false`, `shellui-playground` does not allow `shellui-playground-dev`. To accept that redirect, an owner or a staff member sets the flag, or you add `shellui-playground-dev` to `desktop_redirect_schemes`. A local identity-service with `DEBUG=true` still accepts the variant without the flag. See [Desktop apps](desktop-apps.md).

## Upgrade to 0.8.1

0.8.1 moves desktop sign-in schemes from each OAuth application onto the company.

1. **Set schemes on the company.** `PATCH /api/v1/companies/{id}/` with `{"desktop_redirect_schemes":["shellui-playground"]}`. An empty list turns desktop sign-in off for every method. Migration `companies.0029_company_desktop_redirect_schemes` copies existing non-empty values onto that list (duplicates dropped) and removes `CompanyOAuthClient.desktop_redirect_scheme`. OAuth client and social app requests no longer accept that field. See [Desktop apps](desktop-apps.md).

## Upgrade to 0.8.0

0.8.0 removes the login-events API and requires a registered scheme plus S256 PKCE for desktop sign-in. Web shells need no change.

1. **Stop calling `/api/v1/login-events`.** `GET /api/v1/login-events` and `GET /api/v1/login-events/{id}` are removed. Use `GET /api/v1/events?event_type=identity.auth.login.succeeded,identity.auth.login.failed`. See [Event log](event-log.md).
2. **Register a scheme before a desktop app signs in.** 0.8.0 stored one `desktop_redirect_scheme` on the OAuth application. 0.8.1 moved that allowlist to the company. Send S256 PKCE on every custom-scheme redirect. See [Upgrade to 0.8.1](#upgrade-to-081) and [Desktop apps](desktop-apps.md). Migration `authapi.0018_desktop_custom_scheme_redirect` adds the PKCE challenge column.

`identity.user.updated` fires when a tracked profile field changes. Add a webhook rule if you want that event. See [Webhooks](actions.md).

## Upgrade to 0.7.0

0.7.0 has two breaking changes: Redis becomes required in production, and magic link webhooks no longer carry the sign-in link. It also changes how staff accounts sign in and what the company metrics endpoint returns.

1. **Add Redis before you deploy.** With `DEBUG=false`, the container now exits at startup without `REDIS_URL`, also with `SCHEDULER_ENABLED=false`. See [Shared cache (Redis)](configuration.md#shared-cache-redis).
2. **Remove your external scheduler.** The container now runs `retry_webhooks` and `purge_expired_data` itself. Delete the Coolify Scheduled Tasks or cron entries, or set `SCHEDULER_ENABLED=false` to keep them. See [Scheduled jobs](scheduled-jobs.md).
3. **Stop delivering magic links from webhooks.** The `identity.auth.magic_link.requested` payload no longer contains `magic_link_url`, and identity-service always sends the sign-in email itself. A workflow that mailed the link (for example in n8n) no longer works. See [Magic link](magic-link.md).
4. **Give staff another sign-in method.** Staff and superuser accounts can no longer sign in with a magic link, and their unused links stop working. Make sure every staff member can sign in with OAuth, OIDC, SAML, or a Django admin password. See [Staff accounts](magic-link.md#staff-accounts).
5. **Point global dashboards at `/api/v1/metrics/all`.** `GET /api/v1/metrics` now returns only the token company's series, also for staff. Process metrics, platform-wide user counts, and other companies' series are only on the global endpoint. See [Metrics](metrics.md).
6. **Change staff flags in Django admin.** `PUT /api/v1/users/{id}` returns **400** `admin_only_field` when the body contains `is_staff` or `is_superuser`.

### Account ID migrations

Migration `0014_migrate_oidc_social_account_keys` rekeys OpenID Connect accounts on its own. Migration `0015_scope_self_hosted_gitlab_uids` prefixes self-hosted GitLab account IDs with the GitLab base URL, so two GitLab hosts cannot share an ID. Accounts on `https://gitlab.com` keep their raw ID. The base URL comes from the account's social token when there is one, otherwise from the user's company when that company has exactly one GitLab app.

The migration stops and lists the `social_account` IDs it cannot place: a row that matches more than one GitLab host, already contains `|`, would exceed 191 characters, or collides with an existing ID. Bind each listed row to its app, then run the migrations again:

```bash
python manage.py scope_gitlab_social_uids
python manage.py scope_gitlab_social_uids --account-id 123 --social-app-id 45
```

The first command lists the rows that still need a choice. The second stores the binding for one row without changing its ID; the migration rewrites it on the next run.

## Upgrade to 0.5.0

0.5.0 changes how the shell receives tokens after OAuth (session code delivery), and rotates refresh tokens. Migration `0010_refresh_rotation_oauth_session_code` adds both.

**Session code delivery.** After sign-in, identity-service now redirects with a one-time `shellui_auth_code` instead of tokens in the URL fragment:

1. Update shells to read `shellui_auth_code` from the login callback query string and call `POST /api/v1/oauth/session` with `{"auth_code": "…", "redirect_to": "<same callback URL>"}`.
2. Fragment token delivery is removed. Sign-in always uses the one-time code with PKCE.

**Refresh rotation.** Every refresh now returns a new refresh token and revokes the old one:

- Store the new refresh token after each refresh, and stop using the old one
- Logout revokes the refresh session, so discard both tokens on the client
- Refresh tokens issued before the upgrade stop working, and users sign in again once

## Upgrade to 0.4.1

0.4.1 adds hosting preview sync to the redirect allowlist, and makes API CORS permissive by default:

1. Deploy so migration `0014_companyoauthredirect_source` runs. It adds `source` on `CompanyOAuthRedirect`, and existing rows become `manual`.
2. Keep `CORS_ALLOW_ALL_ORIGINS=true` unless you restrict API origins on purpose. Do not list hosting preview origins in `CORS_ALLOWED_ORIGINS`.
3. Make sure hosting-service can call `PUT` and `DELETE` on `/api/v1/hosting-oauth-redirects` with the caller's identity JWT, so preview origins stay on the allowlist. Since 0.5.0, that caller must be staff or a company owner.

## Upgrade to 0.4.0

0.4.0 moves the OAuth callback from the shell to identity-service. If your provider apps still call back to `{shell}/login/callback`:

1. Change each provider app callback to `https://auth.example.com/api/v1/oauth/callback`.
2. Add every production shell origin to the company redirect allowlist, see [OAuth login](oauth-login.md#redirect-allowlist).
3. Deploy so migration `0013_companyoauthredirect` runs.
4. Use a Shellui admin build that shows the identity callback URL in **OAuth setup**.
