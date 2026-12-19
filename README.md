# Hellagape MCP Server

The Model Context Protocol (MCP) server that gives AI agents controlled,
authenticated access to **[Hellagape](https://hellagape.com)** — a free
online tools site with 1,500+ browser-based tools (converters, calculators,
PDF/image/video utilities, and more) at <https://hellagape.com>.

- **Live endpoint:** `https://hellagape.com/api/mcp.php`
- **Transport:** Streamable HTTP, JSON-RPC 2.0, MCP protocol `2025-03-26`
  (also accepts `2024-11-05` clients). Stateless: no session id, plain JSON
  responses, no SSE stream. Methods: `initialize`, `ping`, `tools/list`,
  `tools/call`; notifications get `202`.
- **Auth:** `Authorization: Bearer <token>` on **every** request, including
  `initialize` and `ping`. The endpoint is disabled until a token is
  generated; only the token's SHA-256 hash is ever stored.
- **Stack:** dependency-free PHP (no Composer) + MySQL, designed to run
  as-is on shared hosting.

This repository is the standalone packaging of the exact server code running
on [hellagape.com](https://hellagape.com), extracted from the site's own
codebase (`public/api/mcp.php` plus its shared helpers) so it can be read,
audited, and self-hosted.

## Tools (11)

| Tool | Args | What it does |
| --- | --- | --- |
| `site_status` | — | Site URL, schema version, catalogue size, open/resolved report counts, report-email set?, MCP last used |
| `reports_list` | `status` (`open`/`resolved`/`all`, default `open`), `limit` ≤ 100 | Visitor broken-tool reports, newest first |
| `report_resolve` | `id` | Mark a report resolved |
| `report_reopen` | `id` | Reopen a resolved report |
| `report_delete_resolved` | `id` | Delete a report; resolved only, open is refused |
| `analytics_summary` | `days` 1–90 (default 30) | Views, visitors, bots/humans, tool runs, searches, referrer groups |
| `top_tools` | `days`, `limit` ≤ 100 | Most-viewed tools with runs + run rate |
| `searches` | `days`, `limit` ≤ 100 | Top on-site searches + zero-result terms |
| `settings_get` | — | Non-secret state only (e.g. *whether* a report email is set, never the address) |
| `report_email_set` | `email` (empty = off) | Set where report copies are emailed |
| `tools_search` | `query`, `limit` ≤ 50 | Search the tool catalogue by name/slug/category |

Tool results carry both a text block and `structuredContent`. Bad arguments
and refused operations come back as `isError` tool results; unknown
tools/methods are JSON-RPC errors (`-32602` / `-32601`).

## Requirements

- **PHP 8.1+** (the code uses `never` return types, `mixed`, `str_contains`,
  `declare(strict_types=1)`) with PDO, `pdo_mysql`, and `mbstring`.
  No Composer packages.
- **MySQL / MariaDB** with InnoDB and `utf8mb4` (the schema is created by
  the bundled migrations; no specific server version is pinned in code).
- HTTPS in front of the endpoint (the token is a bearer credential).

## Repository layout

```
public/api/mcp.php              MCP endpoint (JSON-RPC dispatch + tool implementations)
public/admin/inc/mcp.php        Shared, dependency-free MCP helpers (token, throttle, tool schemas)
public/admin/inc/bootstrap.php  Config loading, PDO, schema migrations, settings storage
public/admin/inc/queries.php    Analytics queries used by the analytics tools
public/admin/inc/layout.php     Admin page layout (used by the Settings reference copy)
public/admin/pages/settings.php Admin → Settings page incl. MCP token UI (reference copy, see below)
public/admin/assets/            Admin CSS/JS for the Settings page
public/admin/config.sample.php  Configuration template (placeholders only)
bin/mcp-token.php               CLI: generate / rotate / revoke / status (packaging addition)
docs/mcp.md                     Upstream operator notes for the live endpoint
tests/                          Upstream Vitest suite for the endpoint
```

Paths intentionally mirror the upstream site tree, so the PHP files are
byte-for-byte the code running on hellagape.com and their relative
`require` paths work unchanged.

## Install (self-hosting)

1. Serve the `public/` directory from your PHP host so the endpoint is
   reachable at `https://your-host/api/mcp.php` (any path works; keep the
   `api/` + `admin/` relative layout).
2. Copy `public/admin/config.sample.php` to `public/admin/config.php`
   (git-ignored — never commit it). Because that file sits inside the
   served tree, add a server deny rule for it as defense in depth
   (Apache: `<Files "config.php"> Require all denied </Files>` in
   `public/admin/.htaccess`; nginx: `location = /admin/config.php { deny all; }`)
   so it can never be downloaded if PHP handling breaks. Fill in your
   MySQL credentials,
   `site_url`, and long random values for `app_secret`, `cron_key`, and
   `setup_key`, e.g. `php -r "echo bin2hex(random_bytes(32));"`.
3. Create the database/user named in the config. Tables are created
   automatically by the bundled migrations on first request
   (`hg_settings`, `hg_reports`, `hg_pageviews`, `hg_events`,
   `hg_searches`, `hg_tools`, `hg_mcp_attempts`, and the rest of the
   Hellagape admin schema).
4. Generate a token:

   ```bash
   php bin/mcp-token.php generate
   ```

   The token (`hg_mcp_…`, 256 bits of randomness) is shown **once**; only
   its SHA-256 hash is stored, in `hg_settings.mcp_token_hash`.
   `php bin/mcp-token.php revoke` disables the endpoint;
   `generate` again rotates (the old token stops working immediately);
   `php bin/mcp-token.php status` shows enabled/created/last-used.
   On the live site the same actions live in Admin → Settings → MCP
   control (`public/admin/pages/settings.php`).

### What a fresh install does and doesn't do

Be aware of exactly what this package is: it is Hellagape's site-control
server, not a generic MCP framework.

- **Works standalone:** the full MCP transport, bearer-token auth and
  throttling, token generate/rotate/revoke, `settings_get`,
  `report_email_set`, and report management (`reports_list`,
  `report_resolve`, `report_reopen`, `report_delete_resolved`) against
  the `hg_reports` table the migrations create.
- **Needs Hellagape site data to be meaningful:** `analytics_summary`,
  `top_tools`, and `searches` read the `hg_pageviews` / `hg_events` /
  `hg_searches` tables, which on hellagape.com are populated by the
  site's own collector. A fresh install returns empty/zero analytics
  until something writes those tables. `tools_search` and the catalogue
  count in `site_status` read `hg_tools` (with a fallback to a
  `public/search-index.json` file if present); a fresh install has an
  empty catalogue.
- **Not included:** the rest of the Hellagape admin (login, routing,
  other pages) and the analytics collector. `settings.php` is included
  as the reference implementation of the token UI; it expects the full
  admin shell around it and will not run by itself — use
  `bin/mcp-token.php` for token management in a standalone install.
- Nothing here creates a token implicitly: until you generate one, every
  request gets a generic `401`.

## Connect a client

Keep the token in an environment variable / secret store
(`HELLAGAPE_MCP_TOKEN`), never in a committed config file.

**OpenCode** (`opencode.json`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "hellagape": {
      "type": "remote",
      "url": "https://hellagape.com/api/mcp.php",
      "enabled": true,
      "oauth": false,
      "headers": {
        "Authorization": "Bearer {env:HELLAGAPE_MCP_TOKEN}"
      }
    }
  }
}
```

**Generic MCP client** (field names vary by client):

```json
{
  "mcpServers": {
    "hellagape": {
      "type": "http",
      "url": "https://hellagape.com/api/mcp.php",
      "oauth": false,
      "headers": { "Authorization": "Bearer ${HELLAGAPE_MCP_TOKEN}" }
    }
  }
}
```

Smoke test with curl (token from your secret store):

```bash
curl -s https://hellagape.com/api/mcp.php \
  -H "Authorization: Bearer $HELLAGAPE_MCP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Without a token this returns `401`; a plain `GET` returns `405`.

## Security notes

- **Hash-only token storage:** only the SHA-256 hash of the token is kept
  (in the database, so deploys cannot wipe or leak it). Verification is
  constant-time (`hash_equals`) and fails closed on empty/malformed input.
- **Throttling:** failed auth attempts are throttled per `REMOTE_ADDR`
  hash (20 failures / 15 minutes → `429`) plus a global cap of 200 /
  15 minutes across all sources (`hg_mcp_attempts`; no raw IPs stored).
  Forwarded-IP headers (`X-Forwarded-For` etc.) are never trusted for the
  throttle key.
- **Transport guards:** POST only, exact `application/json` media type
  required, 64 KiB body cap, no CORS headers at all, and a present browser
  `Origin` must be exactly `https://<site host>` (DNS-rebinding guard;
  real MCP clients send no `Origin`). No PHP session, no cookies.
- **No secrets returned:** `settings_get` / `site_status` report only
  whether values are set — never the report email address or token hash.
  All SQL is bound; limits/days are clamped integers; `LIKE` patterns are
  escaped; visitor hashes are never returned.
- **The token is the whole credential:** whoever holds it can read reports
  (including visitor messages and reply emails), resolve/delete resolved
  reports, and change the report email. There are no read-only tokens —
  treat it like an admin password, serve it over HTTPS only, and rotate
  immediately if it ever appears in a chat, screenshot, repo, or log.
- **Audit is deliberately simple:** `mcp_last_used_at` / `mcp_last_tool`
  in `hg_settings`, stamped only for a validated `tools/call` and
  throttled to one write per 60 s for repeat same-tool calls.

## Tests

`tests/mcp-endpoint-2026-12-18.test.ts` is the upstream Vitest suite
(23 tests): pure logic in `public/admin/inc/mcp.php` exercised through the
PHP CLI, transport guards through PHP's built-in server, the real endpoint
executing tools end-to-end against a stub DB layer, and source-pinned
security/UI invariants. It needs Node + Vitest and a `php` CLI on PATH,
run from the repository root:

```bash
npx vitest run tests/mcp-endpoint-2026-12-18.test.ts
```

## About Hellagape

[Hellagape](https://hellagape.com) is a free collection of 1,500+ online
tools that run in your browser — PDF, image, video, audio, text, developer,
and calculator utilities with no sign-up. This MCP server is how AI agents
help operate the site: checking visitor reports, reading analytics, and
searching the tool catalogue at <https://hellagape.com>.

## License

[MIT](LICENSE) © 2026 Hellagape.
