---
description: Read, replace, and clear the navigation overlay saved for one user and one company.
---

# Sync a navigation overlay

`/api/v1/navigation-overlay` stores one Shellui navigation overlay per user and company. Call it with the same bearer access token as `GET /api/v1/user`. The access token does not include this document.

The token `company_id` selects the row. A `company_id` query value has to match that claim. The same account has a separate document in each company.

## Call the endpoint

Send `GET`, `PUT`, or `DELETE` with the access token in `Authorization`.

```http
GET /api/v1/navigation-overlay
Authorization: Bearer your_access_token_here
```

| Method | Result |
| --- | --- |
| `GET` | `200` with the saved document, or `200` with JSON `null` when nothing is saved for that user and company |
| `PUT` | Replaces the saved document after validation. `200` returns the saved document |
| `DELETE` | Removes the saved document. `204` with an empty body |

A missing or invalid token returns `401`. A `user_id` or `userId` that is not the signed-in account returns `403`, and the saved document stays as it was. Repeating `DELETE` after the document is already gone returns `204`.

## Document shape

`PUT` sends one JSON object. The fields below are the whole document: any other field is rejected. `company_id`, `user_id`, and `userId` are not stored in the document. `company_id` selects the company, and `user_id` or `userId` must be the signed-in account or the request returns `403`.

```json
{
  "version": 1,
  "installedApps": [
    {
      "id": "notes",
      "name": "Notes",
      "origin": "https://notes.example.com",
      "url": "https://notes.example.com/",
      "path": "notes",
      "icon": "https://notes.example.com/icon.svg",
      "thirdParty": true,
      "capabilities": ["theme", "locale", "navigate"],
      "installedAt": "2026-11-20T02:43:00.000Z",
      "updatedAt": "2026-11-20T02:43:00.000Z"
    }
  ],
  "order": ["notes", "/home"],
  "hiddenPaths": ["/archive"],
  "updatedAt": "2026-11-20T02:43:00Z"
}
```

`version` is the number `1`. `installedApps`, `order`, and `hiddenPaths` are required arrays. `updatedAt` on the document is an ISO-8601 timestamp with a timezone. The server overwrites that timestamp on write.

Each installed app is third-party only, so `thirdParty` must be true. These fields are required:

- `id`, `name`, `origin`, `url`, and `path`
- `thirdParty`
- `capabilities`, `installedAt`, and `updatedAt`

`url` and `origin` are `https` URLs with a host and no username or password. `origin` is the origin of `url`, with no path. A loopback or private host is rejected.

`path` is a navigation path, such as `notes` or `/notes`. The optional `icon` field is another `https` URL.

The optional `appId` field is the marketplace catalog slug of the app, such as `notes` or `acme/notes`: lowercase letters, digits and hyphens, with at most one `/`, up to 80 characters. The shell uses it to request [app tokens](jwks.md#app-tokens). `capabilities` accepts `theme`, `locale`, `ui`, `navigate`, `storage`, `ai`, and `app-token`. Update every shell that shares an account before shells write `appId` or `app-token`: an older shell rejects or drops them.

`order` and `hiddenPaths` hold navigation paths or app ids. `..`, spaces, and a second scheme are rejected. A path cannot start with `admin`, `__settings`, `legal`, `files`, `login`, `marketplace`, or `settings`.

## Titles, sections, and deleted sections

These optional fields hold the layout you build in the Shellui navigation editor. Omit them and the document is still valid.

```json
{
  "order": ["group:main", "custom:work"],
  "titles": { "notes": "Team notes" },
  "sections": [
    { "id": "group:main", "title": "Main", "paths": ["home"] },
    { "id": "custom:work", "title": "Work", "paths": ["notes"] }
  ],
  "deletedSectionIds": ["group:chrome"]
}
```

- `titles` maps an item path to a custom title of 1 to 40 visible characters. At most 100 entries.
- `sections` lists sections you arranged or created, at most 12. Each has an `id`, a `title` of 1 to 32 visible characters, and `paths`, its members in order (at most 100). A listed section is the whole truth for its members. A path can be in only one section: a second listing is rejected.
- A section `id` is `group:<slug>` for a section declared in the shell config, or `custom:<id>` for one you created. Ids are lowercase letters, digits, `.`, `_` and `-`.
- `deletedSectionIds` lists `group:<slug>` ids of config sections you removed, at most 50.
- `order` may include section ids next to item paths.

A title with control or invisible characters is rejected, and so is an unknown field inside a section.

`pinnedPaths` is optional. It lists the installed apps shown in the sidebar, with the same rules as `hiddenPaths`. A document without it shows every installed app.

## Capabilities

An installed app may list only these names: `theme`, `locale`, `ui`, `navigate`, `storage`, and `ai`.

`auth` is not accepted. Any other name is rejected too.

## Limits

identity-service rejects the `PUT` before it writes a row when a limit is exceeded:

- The raw body is larger than `64 KB` (`413`)
- `installedApps` has more than 100 entries
- `order` or `hiddenPaths` has more than 200 entries
- `pinnedPaths` has more than 100 entries

A rejected `PUT` leaves the previous document in place.

## Errors

A failed call returns a status. Validation failures and rejected tokens also return `error`.

| Case | Response |
| --- | --- |
| No bearer token, or a token that does not verify | `401` |
| `user_id` names a different account | `403` |
| `company_id` does not match the token, or the account is not a member of that company | `403` |
| Body is not the version 1 document | `400` with `error` |
| `installedApps` has more than 100 entries, or another field fails validation | `400` with `error` |
| Body is larger than `64 KB` | `413` with `error` |
| Agent token | `403` `agent_cannot_edit_navigation` |
| Personal access token on `PUT` or `DELETE` | `403` `pat_cannot_edit_navigation` |
| `PUT` or `DELETE` with an empty `If-Match` | `400` |
| `PUT` with `If-Match: *` when no document exists | `412` |
| `PUT` or `DELETE` with a missing or stale `If-Match` once a document exists | `412` with `error`, and the current `ETag` header. Read the document before you retry: it can change again |

`GET` with a personal access token still returns the saved document.
