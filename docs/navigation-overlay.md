---
description: Read, replace, and clear the navigation overlay saved for the signed-in account.
---

# Sync a navigation overlay

`/api/v1/navigation-overlay` stores the navigation overlay for the signed-in account. Call it with the same bearer access token as `GET /api/v1/user` and `GET /api/v1/preferences`. The access token does not include this document.

The record is one JSON document per account. It is shared by every company that account belongs to. The token `company_id` still has to be a company the account is a member of, same as preferences.

## Call the endpoint

Pass the access token in `Authorization`. `company_id` comes from the token. A `company_id` query value has to match that claim.

```http
GET /api/v1/navigation-overlay
Authorization: Bearer your_access_token_here
```

| Method | Result |
| --- | --- |
| `GET` | `200` with the saved document, or `200` with JSON `null` when nothing is saved |
| `PUT` | Replaces the saved document after validation. `200` returns the saved document |
| `DELETE` | Removes the saved document. `204` with an empty body |

A missing or invalid token returns `401`. A `user_id` or `userId` that is not the signed-in account returns `403`, and the saved document stays as it was. Repeating `DELETE` after the document is already gone returns `204`.

## Document shape

`PUT` sends one JSON object. These fields are required. Any other field is rejected. `company_id`, `user_id`, and `userId` are not part of the document: `company_id` selects the company, and `user_id` or `userId` must be the signed-in account or the request returns `403`.

```json
{
  "version": 1,
  "installedApps": [
    {
      "id": "notes",
      "name": "Notes",
      "url": "https://notes.example.com/",
      "capabilities": ["theme", "locale", "navigate"]
    }
  ],
  "order": ["notes", "/home"],
  "hiddenPaths": ["/archive"],
  "updatedAt": "2026-11-20T02:43:00Z"
}
```

`version` is the number `1`. `installedApps`, `order`, and `hiddenPaths` are arrays. `updatedAt` is an ISO-8601 timestamp with a timezone.

Each installed app includes `id`, `name`, `url`, and `capabilities`. `url` is an `https` URL with a host and no username or password. Optional fields:

- `path`: a navigation path, such as `notes` or `/notes`
- `iconUrl`: another `https` URL
- `firstParty`: `true` or `false`. Omit it for a third-party app

`order` and `hiddenPaths` hold navigation paths or app ids. `..`, spaces, and a second scheme are rejected.

## Titles, sections, and deleted sections

These optional fields hold the layout a person builds in the Shellui navigation editor. Omit them and the document is valid as before.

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
- `sections` lists sections the person arranged or created, at most 12. Each has an `id`, a `title` of 1 to 32 visible characters, and `paths`, its members in order (at most 100). A listed section is the whole truth for its members. A path can be in only one section: a second listing is rejected.
- A section `id` is `group:<slug>` for a section declared in the shell config, or `custom:<id>` for one the person created. Ids are lowercase letters, digits, `.`, `_` and `-`.
- `deletedSectionIds` lists `group:<slug>` ids of config sections the person removed, at most 50.
- `order` may include section ids next to item paths.

A title with control or invisible characters is rejected, and so is an unknown field inside a section.

`pinnedPaths` is optional. It lists the installed apps shown in the sidebar, with the same rules as `hiddenPaths`. A document without it shows every installed app.

## Capabilities

A third-party app may list only these names: `theme`, `locale`, `ui`, `navigate`, `storage`, and `ai`.

`auth` on a third-party app is rejected. Any other name is rejected too. Set `firstParty` to `true` when the app ships inside the same product and needs `auth`. Unknown names are still rejected on a first-party app.

## Limits

identity-service rejects the `PUT` before it writes a row when a limit is exceeded:

- The raw body is larger than `64 KB`
- `installedApps` has more than 100 entries
- `order` or `hiddenPaths` has more than 200 entries
- `pinnedPaths` has more than 100 entries

A rejected `PUT` leaves the previous document in place.

## Errors

| Case | Response |
| --- | --- |
| No bearer token, or a token that does not verify | `401` |
| `user_id` names a different account | `403` `Forbidden.` |
| `company_id` does not match the token, or the account is not a member of that company | `403` |
| Body is not the version 1 document | `400` with `error` |
| Body is larger than `64 KB`, or `installedApps` has more than 100 entries | `400` with `error` |
| Read-only personal access token on `PUT` or `DELETE` | `403` |
| `PUT` or `DELETE` with an empty `If-Match` | `400` |
| `PUT` with `If-Match: *` when no document exists | `412` |
| `PUT` or `DELETE` with a missing or stale `If-Match` once a document exists | `412` with `error`, and the current `ETag` header. Read the document before you retry: it can change again |

`GET` with a read-only personal access token still returns the saved document.
