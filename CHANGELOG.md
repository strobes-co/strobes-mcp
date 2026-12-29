# Changelog

## 1.3.0
- **Breaking:** custom-field values are now under `custom_fields` in every result.
  `get_finding` and `get_asset` called them `fields`.
- **Custom fields everywhere**: `create_asset` and `create_engagement` now take
  `custom_fields`, like `create_finding`. New `update_assets`, and `custom_fields` on
  `update_findings` and `update_engagement`. Updates merge into the existing values. New
  `list_custom_fields` shows each field's slug, type, options and whether it's required.
  Listing fields, and updating them on findings and engagements, needs a Strobes release
  with the public `customFields` query and `bugBulkUpdateCustomFields` mutation.
- `custom_fields_not_saved` lists every field that doesn't hold the value sent: a slug
  Strobes ignored, or a value it dropped and left the old one in place.
- Large `update_findings` custom-field updates report `matched` with `status: queued`.
- Engagements return their custom fields.
- Queries an older Strobes server doesn't support now say so, instead of a raw HTTP 400.

## 1.2.0
- **Custom engagement statuses**: engagements in an org-defined custom status now return
  its name as `state` and its `custom_status_id`, instead of a bare `0`; every engagement
  also returns `parent_state` (`open`, `closed`, `on_hold`). `update_engagement` takes
  `custom_status_id` as an alternative to `state` (strobes#11314).
- **`create_finding` custom fields**: new `custom_fields` parameter for org-specific
  finding fields (strobes#11309).
- **`update_engagement`** handles the API returning the engagement wrapped in a list.

## 1.1.0
- **Reports**: `list_report_templates` (built-in and custom), `get_report_template`,
  `preview_report`, `generate_report`, `list_reports` and `get_report` (status and download
  link). `generate_report` returns the report's `export_id` so you can poll it. Needs a
  Strobes release that has the public `allReports` and `defaultTemplates` queries and
  `exportId` on `generateReport`.

## 0.2.0
- **Browser sign-in** (`strobes-mcp login` / `strobes_login` tool), the same device flow as
  `strobes login`. Credentials are shared with the Strobes CLI and strobes-agents-mcp. Env vars
  still work and are never mixed field-by-field with a stored login. Multi-org profiles.
- **One-command setup** for Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Codex and
  Gemini CLI (`setup`, `install <client>`). The plugin needs no env vars and adds
  `/strobes-mcp:login`, `:triage`, `:posture`.
- **Correct reference codes.** The old docs mapped finding state 3 to "False positive",
  4 to "Accepted risk" and 6 to "Out of scope", but the backend uses 3=duplicate,
  4=not applicable, 6=accepted risk (so "mark false positive" marked findings Duplicate).
  Exposure is 1=high/2=medium/3=low, not public/internal. Tools now take names
  (`state="accepted_risk"`).
- **Working query examples.** The query docs now use valid DjangoQL: `~` instead of `like`,
  quoted yes/no flags, `asset.id`, `asset_tags` / `finding_tags`. Every example is checked
  against the API.
- New: `get_finding` (full detail + web link), `strobes_reference`, typed filters
  (`open_only`, `severity`, `state`, `type`, `order_by`), prompts.
- `update_findings`: checks the match first, refuses empty or >200-match updates unless allowed,
  and reports applied vs pending (bulk updates are asynchronous in Strobes). Dropped `due_date`,
  which the API never accepted.
- `create_asset` works with just name + type (sensitivity and exposure default to medium; the API
  required both). `create_finding` fills the request/response fields web findings require.
- Any GraphQL error now fails the call, instead of partial data reading as "no results".
- MCP best practices: annotations and titles on every tool, instructions, real tool errors,
  compact JSON.
- Streamable HTTP with per-request header auth, a URL allowlist, `--allowed-host` and
  local-only session tools. Dockerfile, CI across Python 3.10–3.13, release workflow, MCP
  Registry `server.json`.
- Depends only on `mcp` + `httpx` (dropped the git-branch `strobes-graphql-client`).
