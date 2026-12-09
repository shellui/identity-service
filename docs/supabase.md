---
description: Use Shellui tokens directly in a Supabase project with third-party auth, so row level security sees each signed-in person, company and app.
---

# Use Shellui tokens with Supabase

A Supabase project can trust a Shellui identity server as a third-party auth provider. Your app then calls Supabase with a Shellui token, and row level security (RLS) reads the person, company and app from the token claims. There is no verification code to write. This page covers the setup, the mandatory policies, and the limits.

## How it works

The shell asks identity-service for a token minted for your app only, and passes it to your app frame. Your app gives that token to supabase-js:

1. Your app calls `shellui.getAccessToken()` from `@shellui/sdk`.
2. The shell works out which app the frame is, from its own records, and calls `POST /api/v1/app-token` on identity-service.
3. identity-service returns a token with `aud` set to `app:` plus your app id, valid for 5 minutes.
4. Supabase checks the signature against the Shellui JSON Web Key Set (JWKS), and your RLS policies check the issuer, the audience and the company.

Shellui services refuse app tokens because the audience does not match, so a token minted for your app cannot call storage, email or any other Shellui API when each service has `IDENTITY_AUDIENCE` set.

## Before you start

You need:

- **A hosted Supabase project**: the Supabase CLI cannot add a custom OpenID Connect (OIDC) provider, so a local Supabase stack cannot trust Shellui
- **The Shellui issuer URL**: the `JWT_ISSUER` of the identity server your shell signs in to, over HTTPS with RS256 keys. For the Europe cloud this is `https://id.eu.shellui.com`
- **An app id**: the marketplace catalog slug of your app, or `appId` on the navigation item in `shellui.config.json`
- **The `app-token` capability**: marketplace apps declare it in their catalog entry. Navigation items from `shellui.config.json` only need `appId`

An app id uses lowercase letters, digits and hyphens, with at most one `/`, up to 80 characters: `files` or `acme/kanban`.

## Add Shellui as a provider

In the Supabase dashboard, open **Authentication**, then **Sign In / Providers**, then **Third-Party Auth**. Choose **Add provider**, then **Custom OIDC**, and enter the issuer URL.

With the Supabase Management API, where `SUPABASE_ACCESS_TOKEN` holds your Supabase personal access token:

```bash
curl -X POST \
  "https://api.supabase.com/v1/projects/your_project_ref/config/auth/third-party-auth" \
  -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"oidc_issuer_url": "https://id.eu.shellui.com"}'
```

Supabase reads `/.well-known/openid-configuration` on the issuer, then the keys at `jwks_uri`. The list endpoint of the same API shows `resolved_jwks` with the Shellui `kid` once it worked. There is no audience field: you enforce the audience in SQL, as shown below.

## Create the client

Pass `shellui.getAccessToken()` as the `accessToken` option of supabase-js:

```typescript
import { createClient } from "@supabase/supabase-js";
import { shellui } from "@shellui/sdk";

export const supabase = createClient(
  your_supabase_url,
  your_supabase_publishable_key,
  { accessToken: async () => shellui.getAccessToken() },
);
```

`getAccessToken()` returns a token for this app only and fetches a new one before it expires. Do not call the `supabase.auth` sign-in methods. When it returns `null`, show a signed-out state: the person is signed out, the app has no app id or no `app-token` grant, or the shell is older than this feature.

## Write the RLS policies

Every table, Storage bucket and Realtime channel needs one restrictive policy that checks the issuer and your app audience. Supabase does not check `aud` on third-party tokens, so without this policy your project accepts every token from the issuer: other apps' tokens, shell session tokens and personal access tokens.

### Shared helpers

Create the helpers once, with your issuer and your app audience:

```sql
create schema if not exists app;

create or replace function app.shellui_issuer() returns text
  language sql immutable as $$ select 'https://id.eu.shellui.com' $$;

create or replace function app.shellui_audience() returns text
  language sql immutable as $$ select 'app:acme/kanban' $$;

create or replace function app.shellui_trusted() returns boolean
  language sql stable as $$
  select (auth.jwt()->>'iss') = app.shellui_issuer()
     and case jsonb_typeof(auth.jwt()->'aud')
           when 'string' then (auth.jwt()->>'aud') = app.shellui_audience()
           when 'array' then (auth.jwt()->'aud') @> to_jsonb(app.shellui_audience())
           else false
         end
$$;
```

`app.shellui_trusted()` is true only for a token from your issuer with your app audience. The next helpers read the claims your policies use:

```sql
create or replace function app.shellui_user_id() returns text
  language sql stable as $$ select auth.jwt()->>'sub' $$;

create or replace function app.shellui_company_id() returns bigint
  language sql stable as $$
  select nullif(auth.jwt()->>'company_id', '')::bigint $$;

create or replace function app.shellui_is_owner() returns boolean
  language sql stable as $$
  select coalesce(
    (auth.jwt()->'user_metadata'->>'is_company_owner')::boolean, false) $$;

create or replace function app.shellui_read_only() returns boolean
  language sql stable as $$
  select coalesce((auth.jwt()->>'pat_ro')::boolean, false) $$;
```

`sub` is the Shellui user id as text, not a UUID. Store user references in `text` columns and do not use `auth.uid()`, which casts `sub` to `uuid`.

### A table with company isolation

This table stores tasks per company and refuses tokens from other issuers and apps:

```sql
create table public.tasks (
  id bigint generated always as identity primary key,
  company_id bigint not null default app.shellui_company_id(),
  created_by text not null default app.shellui_user_id(),
  title text not null,
  done boolean not null default false
);
alter table public.tasks enable row level security;

-- Mandatory: only this issuer and this app audience.
create policy "shellui issuer and audience" on public.tasks
  as restrictive to authenticated
  using ((select app.shellui_trusted()));
```

A restrictive policy is combined with every other policy using AND, so it applies to every operation. Add these policies next to it so read-only tokens cannot write:

```sql
create policy "read-only tokens cannot insert" on public.tasks
  as restrictive for insert to authenticated
  with check (not (select app.shellui_read_only()));
create policy "read-only tokens cannot update" on public.tasks
  as restrictive for update to authenticated
  using (not (select app.shellui_read_only()))
  with check (not (select app.shellui_read_only()));
create policy "read-only tokens cannot delete" on public.tasks
  as restrictive for delete to authenticated
  using (not (select app.shellui_read_only()));
```

The permissive policies then grant access within the company:

```sql
create policy "read company tasks" on public.tasks
  for select to authenticated
  using (company_id = (select app.shellui_company_id()));

create policy "add company tasks" on public.tasks
  for insert to authenticated
  with check (company_id = (select app.shellui_company_id())
              and created_by = (select app.shellui_user_id()));

create policy "update own tasks" on public.tasks
  for update to authenticated
  using (company_id = (select app.shellui_company_id())
         and created_by = (select app.shellui_user_id()));

create policy "owners delete tasks" on public.tasks
  for delete to authenticated
  using (company_id = (select app.shellui_company_id())
         and (select app.shellui_is_owner()));
```

### Why each check is needed

Each check closes a different gap:

- **Issuer**: anyone signed in to any company on the identity server gets tokens from that issuer
- **Audience**: Supabase does not check `aud`. Shell session tokens and plain personal access tokens carry `aud` `shellui` and `role` `authenticated`, so the audience check is what keeps them out
- **Company**: one issuer serves every company in the region, and `company_id` is unique per issuer only
- **Every table**: a table with RLS enabled and no restrictive policy accepts every authenticated token from the issuer

The table below shows which tokens reach a table:

| Token | `aud` | `role` | No restrictive policy | With the restrictive policy |
| --- | --- | --- | --- | --- |
| Your app's token | `app:` + your app id | `authenticated` | Accepted | Accepted |
| Another app's token | `app:` + its app id | `authenticated` | Accepted | Rejected |
| Shell session token | `shellui` | `authenticated` | Accepted | Rejected |
| Plain personal access token | `shellui` | `authenticated` | Accepted | Rejected |
| Personal access token bound to your app | `app:` + your app id | `authenticated` | Accepted | Accepted |
| Refresh token, MCP agent token | `shellui` or the MCP URL | none | Runs as `anon` | Runs as `anon` |

Shellui cannot detect a project that skips the restrictive policy. A Supabase project used by the shell itself, not by one app, can return `'shellui'` from `app.shellui_audience()`: only shell session tokens and plain personal access tokens are then accepted.

## Storage policies

Storage objects need the same restrictive policy, then a folder rule per company:

```sql
create policy "shellui issuer and audience" on storage.objects
  as restrictive to authenticated
  using ((select app.shellui_trusted()));

create policy "company folder read" on storage.objects
  for select to authenticated
  using (bucket_id = 'files'
         and (storage.foldername(name))[1]
             = (select auth.jwt()->>'company_id'));

create policy "company folder write" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'files'
              and (storage.foldername(name))[1]
                  = (select auth.jwt()->>'company_id'));
```

## Realtime policies

Private Realtime channels follow the same pattern, with one channel per company:

```sql
create policy "shellui issuer and audience" on realtime.messages
  as restrictive to authenticated
  using ((select app.shellui_trusted()));

create policy "company channel" on realtime.messages
  for select to authenticated
  using ((select realtime.topic())
         = 'company:' || (select auth.jwt()->>'company_id'));
```

Postgres Changes follow the table policies.

## Edge Functions

Edge Functions let the database verify the token:

- Create the supabase-js client inside the function with `accessToken` returning the token from the `Authorization` header, and let RLS decide
- To read the caller's claims without JWT code, call an RPC such as `app.whoami()` that returns `auth.jwt()` and checks `app.shellui_trusted()`
- Check `app.shellui_trusted()` before you use the `service_role` key. A function that switches to `service_role` skips RLS, so run the check first and refuse the call when it is false, then filter every query by the `sub` and `company_id` claims
- Set `verify_jwt = false` for functions called with Shellui tokens. Supabase does not document whether `verify_jwt` accepts third-party tokens

## Token claims

An app token is a JWT signed with RS256, with a `kid` header that matches the issuer JWKS. Your policies can read these claims through `auth.jwt()`:

| Claim | Value |
| --- | --- |
| `iss` | The issuer URL, identical to `issuer` in the discovery document |
| `aud` | `app:` + your app id, always a string |
| `sub` | The Shellui user id as text, for example `"42"` |
| `role` | `authenticated` |
| `email` | The person's email address |
| `company_id` | The company id, a number |
| `user_metadata` | `name`, `full_name`, `is_company_owner` and `groups` |
| `token_type` | `app_access` |
| `user_id`, `exp`, `iat`, `jti` | The Shellui user id, expiry, issue time and token id |

The token has no `app_metadata`, `auth_time` or `sid`, so an app backend gets no session marker.

A personal access token bound to your app also carries `pat_id` and `pat_ro`.

## Personal access tokens for scripts

Scripts and agents that call your Supabase project without the shell use a personal access token bound to your app. Create it with `app_id`, where `ACCESS_TOKEN` holds a shell session access token:

```bash
curl -X POST https://id.eu.shellui.com/api/v1/personal-access-tokens \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "kanban sync", "app_id": "acme/kanban", "read_only": true}'
```

The token has `aud` `app:acme/kanban` and `token_type` `app_access`, so no Shellui service accepts it. A Shellui CLI or another client signed in with a session token can also call `POST /api/v1/app-token` like the shell does.

## Limits and revocation

Supabase checks the signature and `exp` only. It never asks identity-service whether a token was revoked:

- **App tokens**: sign-out, member removal and app removal reach Supabase when the app token expires, after 5 minutes by default (`APP_TOKEN_LIFETIME`)
- **Personal access tokens**: a token revoked in Shellui, or one whose owner left the company, keeps working in Supabase until it expires, after 30 days by default (`PERSONAL_ACCESS_TOKEN_LIFETIME`). Bind tokens to one app and use `read_only` where you can
- **MCP agent tokens**: they carry no `role`, so they run as `anon`
- **Billing**: Supabase bills third-party monthly active users above the plan quota

These options can reduce the personal access token window. None is built yet:

| Option | Effect | Cost |
| --- | --- | --- |
| Shorter lifetime, or an expiry chosen per token | Shorter exposure for every use of personal access tokens | A per-token expiry field |
| Exchange the personal access token for a 5-minute app token before each session | Revocation applies within 5 minutes | One extra request per session |
| Revocation table in your database, filled from a Shellui feed | Works for direct Data API calls | A new identity-service feed, one lookup per request |
| Introspection endpoint called from Edge Functions | Immediate in functions | Does not cover the Data API or Realtime |

## Key rotation

Supabase can take up to 30 minutes to see a new signing key. Rotate with the next-key steps in [JWT and JWKS](jwks.md#rotate-the-signing-key): publish the next key, wait at least 1 hour, then promote it. An emergency rotation skips the wait, and Supabase calls fail for up to 30 minutes.

## Identity server settings

identity-service is ready for Supabase with its default settings. These variables change the behavior:

| Variable | Default | Effect |
| --- | --- | --- |
| `JWT_ROLE_ON_SESSION_TOKENS_DISABLED` | `false` | `true` leaves `role` off shell session tokens. App tokens and personal access tokens keep it |
| `JWT_ROLE_CLAIM` | `authenticated` | Empty removes `role` from every token. No other value is accepted |
| `APP_TOKENS_ENABLED` | `true` | `false` turns off `POST /api/v1/app-token` |
| `APP_TOKEN_LIFETIME` | `5m` | App token lifetime, at most `15m` |
| `OIDC_DISCOVERY_ENABLED` | `true` | `false` stops serving discovery on region and standalone. Use `jwks_url` in Supabase instead |

With `DEBUG=false`, identity-service refuses to start when `JWT_ISSUER` ends with `/`, so the token `iss` and the discovery `issuer` always match.

## Related

- [JWT and JWKS](jwks.md): every token, its claims, and key rotation
- [Metrics and access tokens](metrics.md): personal access tokens
- [Configuration](configuration.md): all environment variables
