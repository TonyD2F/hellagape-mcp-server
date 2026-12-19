# Hellagape MCP endpoint

MCP (Model Context Protocol) control for hellagape.com, built 2026-12-18 at
Tony's fresh request. This supersedes the Dec 15 removal of the earlier
agent hub — it is a new, minimal implementation, not a restore.

- **Endpoint:** `https://hellagape.com/api/mcp.php`
  (`public/api/mcp.php`, shared helpers in `public/admin/inc/mcp.php`)
- **Transport:** Streamable HTTP, JSON-RPC 2.0, protocol `2025-03-26`
  (also accepts `2024-11-05` clients). Stateless: no `Mcp-Session-Id`,
  every response is plain JSON (no SSE stream). Methods: `initialize`,
  `ping`, `tools/list`, `tools/call`; notifications get `202`.
- **Auth:** `Authorization: Bearer <token>` on **every** request,
  including `initialize` and `ping`.

## Enable it (Tony, one time)

The endpoint is **disabled** until a token exists — unauthenticated calls
get a generic `401` either way, so probing reveals nothing.

1. Go to **Admin → Settings → MCP control**.
2. Click **Generate token**. The token (`hg_mcp_…`) is shown **once**,
   with a **Copy token** button. The card also shows a ready-made
   **client config snippet** (with a copy button) — right after
   generating it contains the real token; at any other time it carries
   a `${HELLAGAPE_MCP_TOKEN}` placeholder. Copy it into your MCP
   client's secret store immediately, and never commit a snippet that
   contains the real token.
3. Only the token's SHA-256 hash is kept, in the database
   (`hg_settings.mcp_token_hash`), so site deploys cannot wipe it and a
   database leak does not reveal a usable token. Verification is
   constant-time; failed attempts are throttled per `REMOTE_ADDR`
   (20 failures / 15 minutes → `429`) plus a global cap of 200 /
   15 minutes across all sources. Forwarded-IP headers
   (`X-Forwarded-For` etc.) are never trusted for the throttle key —
   they are spoofable without a known trusted-proxy list.

**Rotate** = Generate again in Settings (the old token stops working
immediately). **Revoke** = the Revoke button (endpoint disabled until a
new token is generated). Rotate at once if the token ever appears in a
chat, screenshot, repo, or log. Never commit it, never paste it into
issues or docs.

## Connect a client

Any client that supports remote Streamable HTTP servers with a bearer
header works. Generic shape (field names vary by client):

```json
{
  "mcpServers": {
    "hellagape": {
      "type": "http",
      "url": "https://hellagape.com/api/mcp.php",
      "headers": { "Authorization": "Bearer ${HELLAGAPE_MCP_TOKEN}" }
    }
  }
}
```

Keep the token in an environment variable / secret store, not in a
committed config file.

Smoke test with curl (token from your secret store):

```bash
curl -s https://hellagape.com/api/mcp.php \
  -H "Authorization: Bearer $HELLAGAPE_MCP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Without a token this returns `401`; a plain `GET` returns `405`.

## Tools

| Tool | Args | What it does |
| --- | --- | --- |
| `site_status` | — | Site URL, schema version, catalogue size, open/resolved reports, report-email set?, MCP last used |
| `reports_list` | `status` (`open`/`resolved`/`all`, default `open`), `limit` ≤100 | Broken-tool reports, newest first — **check these first** |
| `report_resolve` | `id` | Mark resolved (after the fix ships live) |
| `report_reopen` | `id` | Reopen a resolved report |
| `report_delete_resolved` | `id` | Delete; resolved only, open is refused |
| `analytics_summary` | `days` 1–90 (default 30) | Views, visitors, bots/humans, tool runs, searches, referrer groups |
| `top_tools` | `days`, `limit` ≤100 | Most-viewed tools with runs + run rate |
| `searches` | `days`, `limit` ≤100 | Top on-site searches + zero-result terms |
| `settings_get` | — | Non-secret state only (e.g. *whether* a report email is set, never the address) |
| `report_email_set` | `email` (empty = off) | Set where report copies are emailed |
| `tools_search` | `query`, `limit` ≤50 | Search the tool catalogue by name/slug/category |

Tool results carry both a text block and `structuredContent`. Bad
arguments and refused operations come back as `isError` tool results;
unknown tools/methods are JSON-RPC errors (`-32602` / `-32601`).

## Security notes

- POST only, exact `application/json` media type required (parameters
  like `; charset=utf-8` allowed; `application/jsonx` is not), 64 KiB
  body cap, no CORS headers, a present browser `Origin` must be
  exactly `https://hellagape.com` (no http, www, port, or path —
  DNS-rebinding guard). No PHP session, no cookies.
- The token is the whole credential: whoever holds it can read reports
  (including visitor messages and reply emails), resolve/delete resolved
  reports, and change the report email. There are no read-only tokens —
  treat it like the admin password.
- Audit is deliberately simple: `hg_settings` `mcp_last_used_at` /
  `mcp_last_tool`, shown in Admin → Settings. It stamps only for a
  validated `tools/call` (never `initialize`/`ping`/`tools/list`/
  notifications), throttled to one write per 60 s for repeat same-tool
  calls; a tool change always stamps. There is no per-call log.
- All SQL is bound; limits/days are clamped integers; `LIKE` patterns
  are escaped. Visitor hashes are never returned.
- If a future host strips the `Authorization` header before PHP (some
  CGI setups do), the endpoint also checks `REDIRECT_HTTP_AUTHORIZATION`
  and `getallheaders()`. On the current LiteSpeed host the header
  reaches PHP directly.

## Deploying changes

Per-file TUS upload of only the changed PHP files — never an archive
deploy for this (archives delete server-only `admin/config.php`).
Order: `admin/inc/bootstrap.php` → `admin/inc/mcp.php` →
`admin/pages/settings.php` → `api/mcp.php`, then verify: unauthenticated
POST `401`, GET `405`, homepage/admin/ads.txt still `200`.

Tests: `tests/mcp-endpoint-2026-12-18.test.ts` (23 — pure logic via the
PHP CLI, transport guards via PHP's built-in server, the real endpoint
executing tools end-to-end against a stub DB layer — fake PDO +
file-backed settings, since this box has no pdo_sqlite/pdo_mysql — and
source-pinned security/UI invariants).
