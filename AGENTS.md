# Agent notes

## Shellui guidelines

When writing or reviewing user-facing copy in this repo (templates, docs, UI strings, emails, changelogs that ship to users), follow the versioned Shellui handbooks. Read the markdown. Do not scrape the HTML.

- Writing: https://shellui.com/guidelines/writing.md
- Building a page / chrome: https://shellui.com/design.md and https://shellui.com/guidelines/web-design.md
- Hub: https://shellui.com/guidelines/

Canonical source lives in `shellui/website` (`content/guidelines/`, `skills/writing-guidelines/`). Prefer fetching the published `.md` URLs above when working outside that repo.

### Hard rules from writing guidelines

- Product name is **Shellui** only
- Ban em dashes (`—`) and en dashes (`–`) used as punctuation; prefer a hyphen (`-`) or split the sentence
- Straight quotes in markdown source; ellipsis `…`, not three dots `...`
- Avoid banned filler: easy, simple, quick, seamless, robust, powerful, just, very, really, simply

## Run it locally

- **Tests need no other service.** Run `uv run python manage.py test --parallel` with the variables of the test job in `.github/workflows/ci.yml`. Add a module path to run one file.
- **To try the API,** start this service and what it depends on, not the whole stack: `../shellui/dev/stack up --edit identity`. It answers on http://localhost:8001 and reloads on save.
- Read logs with `../shellui/dev/stack logs identity`. When you are done, stop what you started: `../shellui/dev/stack down identity`.
- It works with Docker and without it, and needs the [shellui](https://github.com/shellui/shellui) repo next to this one. Other commands: [dev stack guide](https://github.com/shellui/shellui/blob/develop/docs/dev-stack.md#run-only-what-you-need).
