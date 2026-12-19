import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';

// Tony 2026-12-18 fresh-asked for MCP control of hellagape.com (supersedes
// the Dec 15 hub removal). Endpoint: public/api/mcp.php, Streamable HTTP
// JSON-RPC, Bearer token whose hash only is stored in hg_settings,
// disabled until Tony generates a token in Admin → Settings.
//
// No pdo_sqlite/pdo_mysql locally, so: (1) the pure logic in
// admin/inc/mcp.php is exercised for real through the PHP CLI, (2) the
// endpoint's pre-auth transport guards are exercised through PHP's
// built-in server, (3) the real endpoint executes tools end-to-end
// against a stub DB layer (fake PDO + file-backed settings), and
// (4) remaining security invariants are pinned by source checks.

const src = (p: string) => fs.readFileSync(p, 'utf8');

const hasPhp = (() => {
  try { execFileSync('php', ['-v'], { stdio: 'ignore' }); return true; } catch { return false; }
})();

function phpJson(code: string): any {
  const out = execFileSync('php', ['-r', code], { encoding: 'utf8' });
  return JSON.parse(out);
}

describe.skipIf(!hasPhp)('MCP pure logic (executed via php CLI)', () => {
  const r = phpJson(`
    require 'public/admin/inc/mcp.php';
    $token = hg_mcp_generate_token();
    $token2 = hg_mcp_generate_token();
    $hash = hg_mcp_token_hash($token);
    $throws = function ($fn) { try { $fn(); return false; } catch (InvalidArgumentException) { return true; } };
    echo json_encode([
      'tokenFormat' => (bool) preg_match('/^hg_mcp_[0-9a-f]{64}$/', $token),
      'tokensUnique' => $token !== $token2,
      'hashIsSha256' => (bool) preg_match('/^[0-9a-f]{64}$/', $hash) && $hash !== $token,
      'verifyOk' => hg_mcp_token_verify($token, $hash),
      'verifyWrong' => hg_mcp_token_verify($token2, $hash),
      'verifyDisabledNull' => hg_mcp_token_verify($token, null),
      'verifyRevokedEmpty' => hg_mcp_token_verify($token, ''),
      'verifyMalformedHash' => hg_mcp_token_verify($token, 'not-a-hash'),
      'verifyEmptyPresented' => hg_mcp_token_verify('', $hash),
      'verifyNullPresented' => hg_mcp_token_verify(null, $hash),
      'verifyOversized' => hg_mcp_token_verify(str_repeat('a', 600), $hash),
      'bearer' => hg_mcp_bearer_token('Bearer abc123'),
      'bearerLower' => hg_mcp_bearer_token('bearer abc123'),
      'bearerBasic' => hg_mcp_bearer_token('Basic abc123'),
      'bearerEmpty' => hg_mcp_bearer_token('Bearer '),
      'bearerNull' => hg_mcp_bearer_token(null),
      'intDefault' => hg_mcp_int_arg([], 'days', 30, 1, 90),
      'intOk' => hg_mcp_int_arg(['days' => 7], 'days', 30, 1, 90),
      'intRejectsFloat' => $throws(fn() => hg_mcp_int_arg(['days' => 1.5], 'days', 30, 1, 90)),
      'intRejectsString' => $throws(fn() => hg_mcp_int_arg(['days' => '7'], 'days', 30, 1, 90)),
      'intRejectsOverMax' => $throws(fn() => hg_mcp_int_arg(['days' => 91], 'days', 30, 1, 90)),
      'intRejectsUnderMin' => $throws(fn() => hg_mcp_int_arg(['id' => 0], 'id', 0, 1, PHP_INT_MAX)),
      'intMissingRequired' => $throws(fn() => hg_mcp_int_arg([], 'id', 0, 1, PHP_INT_MAX)),
      'strRequired' => $throws(fn() => hg_mcp_string_arg([], 'query', 100)),
      'strEmptyRequired' => $throws(fn() => hg_mcp_string_arg(['query' => '  '], 'query', 100)),
      'strEmptyOptional' => hg_mcp_string_arg(['email' => ''], 'email', 191, false),
      'strTooLong' => $throws(fn() => hg_mcp_string_arg(['query' => str_repeat('a', 101)], 'query', 100)),
      'strTrims' => hg_mcp_string_arg(['query' => '  qr  '], 'query', 100),
      'likeEscape' => hg_mcp_like_escape('50%_\\\\'),
      'toolNames' => hg_mcp_tool_names(),
      'tools' => hg_mcp_tools(),
      'protocol' => HG_MCP_PROTOCOL,
      'auditThrottleSec' => HG_MCP_AUDIT_THROTTLE_SEC,
      'auditFirstUse' => hg_mcp_audit_should_stamp(null, null, 'reports_list', 1000000),
      'auditGarbageStamp' => hg_mcp_audit_should_stamp('not-a-date', 'reports_list', 'reports_list', 1000000),
      'auditSameToolThrottled' => hg_mcp_audit_should_stamp(gmdate('c', 1000000 - 30), 'reports_list', 'reports_list', 1000000),
      'auditSameToolAfterWindow' => hg_mcp_audit_should_stamp(gmdate('c', 1000000 - 61), 'reports_list', 'reports_list', 1000000),
      'auditToolChangeStamps' => hg_mcp_audit_should_stamp(gmdate('c', 1000000 - 5), 'reports_list', 'site_status', 1000000),
      'auditEmptyTool' => hg_mcp_audit_should_stamp(null, null, '', 1000000),
      'failLimit' => HG_MCP_FAIL_LIMIT,
      'failGlobalLimit' => HG_MCP_FAIL_GLOBAL_LIMIT,
      'throttleKey' => hg_mcp_throttle_key('203.0.113.7', 'secret'),
      'throttleKeySamePeer' => hg_mcp_throttle_key('203.0.113.7', 'secret'),
      'throttleKeyOtherPeer' => hg_mcp_throttle_key('203.0.113.8', 'secret'),
      'throttleKeyBogus' => hg_mcp_throttle_key('not-an-ip', 'secret'),
      'throttleKeyNull' => hg_mcp_throttle_key(null, 'secret'),
      'throttleKeyV6' => hg_mcp_throttle_key('2001:db8::1', 'secret'),
      'ct' => array_map('hg_mcp_is_json_content_type', [
        'application/json', 'application/json; charset=utf-8',
        'Application/JSON ; charset="utf-8"', 'application/jsonx',
        'application/json-malicious', 'application/json;',
        'application/json; charset', 'text/json', '', null,
        'application/json; charset=utf-8; x=1',
      ]),
      'origin' => array_map(fn($o) => hg_mcp_origin_allowed($o, 'https://hellagape.com'), [
        null, '', 'https://hellagape.com', 'https://hellagape.com:443',
        'https://HELLAGAPE.COM', 'http://hellagape.com',
        'https://www.hellagape.com', 'https://hellagape.com:8443',
        'https://hellagape.com/', 'https://user@hellagape.com',
        'https://hellagape.com.', 'https://hellagape.com.evil.com', 'null',
      ]),
      'originBadSite' => hg_mcp_origin_allowed('https://hellagape.com', ''),
    ]);
  `);

  it('token generation + hash-only storage model', () => {
    expect(r.tokenFormat).toBe(true);
    expect(r.tokensUnique).toBe(true);
    expect(r.hashIsSha256).toBe(true);
  });

  it('verification fails closed (disabled / revoked / malformed)', () => {
    expect(r.verifyOk).toBe(true);
    expect(r.verifyWrong).toBe(false);
    expect(r.verifyDisabledNull).toBe(false);
    expect(r.verifyRevokedEmpty).toBe(false);
    expect(r.verifyMalformedHash).toBe(false);
    expect(r.verifyEmptyPresented).toBe(false);
    expect(r.verifyNullPresented).toBe(false);
    expect(r.verifyOversized).toBe(false);
  });

  it('bearer parsing is strict', () => {
    expect(r.bearer).toBe('abc123');
    expect(r.bearerLower).toBe('abc123');
    expect(r.bearerBasic).toBeNull();
    expect(r.bearerEmpty).toBeNull();
    expect(r.bearerNull).toBeNull();
  });

  it('argument validation bounds everything', () => {
    expect(r.intDefault).toBe(30);
    expect(r.intOk).toBe(7);
    expect(r.intRejectsFloat).toBe(true);
    expect(r.intRejectsString).toBe(true);
    expect(r.intRejectsOverMax).toBe(true);
    expect(r.intRejectsUnderMin).toBe(true);
    expect(r.intMissingRequired).toBe(true);
    expect(r.strRequired).toBe(true);
    expect(r.strEmptyRequired).toBe(true);
    expect(r.strEmptyOptional).toBe('');
    expect(r.strTooLong).toBe(true);
    expect(r.strTrims).toBe('qr');
    expect(r.likeEscape).toBe('50\\%\\_\\\\');
  });

  it('tool catalogue is exactly the requested set, with schemas', () => {
    expect(r.protocol).toBe('2025-03-26');
    expect(r.toolNames).toEqual([
      'site_status', 'reports_list', 'report_resolve', 'report_reopen',
      'report_delete_resolved', 'analytics_summary', 'top_tools', 'searches',
      'settings_get', 'report_email_set', 'tools_search',
    ]);
    for (const tool of r.tools) {
      expect(tool.description.length).toBeGreaterThan(20);
      expect(tool.inputSchema.type).toBe('object');
      expect(tool.inputSchema.additionalProperties).toBe(false);
      expect(typeof tool.annotations.readOnlyHint).toBe('boolean');
    }
    const byName = Object.fromEntries(r.tools.map((t: any) => [t.name, t]));
    expect(byName.report_delete_resolved.annotations.destructiveHint).toBe(true);
    expect(byName.report_resolve.inputSchema.required).toEqual(['id']);
    expect(byName.tools_search.inputSchema.required).toEqual(['query']);
    expect(byName.reports_list.inputSchema.properties.status.enum)
      .toEqual(['open', 'resolved', 'all']);
    expect(byName.analytics_summary.inputSchema.properties.days.maximum).toBe(90);
  });

  it('throttle key is REMOTE_ADDR-only; content-type + origin are exact', () => {
    expect(r.failLimit).toBe(20);
    expect(r.failGlobalLimit).toBe(200);
    expect(r.throttleKey).toMatch(/^[0-9a-f]{64}$/);
    expect(r.throttleKeySamePeer).toBe(r.throttleKey);
    expect(r.throttleKeyOtherPeer).not.toBe(r.throttleKey);
    expect(r.throttleKeyV6).not.toBe(r.throttleKey);
    // missing/invalid peer collapses to one shared bucket, never none
    expect(r.throttleKeyBogus).toBe(r.throttleKeyNull);
    expect(r.ct).toEqual([true, true, true, false, false, false, false, false, false, false, true]);
    expect(r.origin).toEqual([true, true, true, true, true, false, false, false, false, false, false, false, false]);
    expect(r.originBadSite).toBe(false);
  });

  it('audit stamp is throttled: same tool inside the window skips the DB write', () => {
    expect(r.auditThrottleSec).toBe(60);
    expect(r.auditFirstUse).toBe(true);
    expect(r.auditGarbageStamp).toBe(true);
    expect(r.auditSameToolThrottled).toBe(false);
    expect(r.auditSameToolAfterWindow).toBe(true);
    expect(r.auditToolChangeStamps).toBe(true);
    expect(r.auditEmptyTool).toBe(false);
  });
});

describe.skipIf(!hasPhp)('MCP endpoint transport guards (php built-in server, no DB)', () => {
  let server: ChildProcess;
  const port = 18741;
  const base = `http://127.0.0.1:${port}/api/mcp.php`;

  beforeAll(async () => {
    server = spawn('php', ['-S', `127.0.0.1:${port}`, '-t', 'public'], { stdio: 'ignore' });
    for (let i = 0; i < 50; i++) {
      try {
        await fetch(base);
        return;
      } catch {
        await new Promise((res) => setTimeout(res, 100));
      }
    }
    throw new Error('php server did not start');
  });
  afterAll(() => server?.kill());

  it('GET is 405 with Allow: POST and a JSON-RPC error', async () => {
    const res = await fetch(base);
    expect(res.status).toBe(405);
    expect(res.headers.get('allow')).toBe('POST');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    const body = await res.json();
    expect(body.jsonrpc).toBe('2.0');
    expect(body.error.code).toBe(-32600);
  });

  it('non-JSON POST is 415', async () => {
    const res = await fetch(base, { method: 'POST', body: 'hello' });
    expect(res.status).toBe(415);
  });

  it('oversized body is 413 before auth/DB', async () => {
    const res = await fetch(base, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', pad: 'x'.repeat(70_000) }),
    });
    expect(res.status).toBe(413);
  });

  it('exact media type: application/jsonx is 415, json;charset passes the guard', async () => {
    for (const ct of ['application/jsonx', 'application/json-malicious', 'application/json;']) {
      const res = await fetch(base, {
        method: 'POST', headers: { 'Content-Type': ct },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      });
      expect(res.status).toBe(415);
    }
    const ok = await fetch(base, {
      method: 'POST', headers: { 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    expect(ok.status).not.toBe(415); // passes to auth/DB (no config here)
  });

  it('cross-origin browser request is 403 (DNS-rebinding guard)', async () => {
    const res = await fetch(base, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    expect(res.status).toBe(403);
  });
});

describe('MCP endpoint + settings security invariants (source)', () => {
  const endpoint = src('public/api/mcp.php');
  const lib = src('public/admin/inc/mcp.php');
  const settings = src('public/admin/pages/settings.php');
  const bootstrap = src('public/admin/inc/bootstrap.php');

  it('auth: hash-only in hg_settings, constant-time, generic 401, throttle', () => {
    expect(endpoint).toContain("hg_setting('mcp_token_hash')");
    expect(endpoint).toContain('hg_mcp_token_verify(');
    expect(lib).toContain('hash_equals($storedHash');
    expect(endpoint).toContain("header('WWW-Authenticate: Bearer");
    expect(endpoint).toContain('hg_mcp_attempts');
    expect(endpoint).toContain('429');
    // throttle keyed on REMOTE_ADDR only — never the spoofable forwarded
    // headers hg_ip_hash()/hg_client_ip() trust — plus a global cap
    expect(endpoint).toContain("$_SERVER['REMOTE_ADDR']");
    expect(endpoint).toContain('hg_mcp_throttle_key(');
    expect(endpoint).not.toContain('hg_ip_hash(');
    expect(endpoint).not.toContain('HTTP_X_FORWARDED_FOR');
    expect(endpoint).not.toContain('HTTP_CF_CONNECTING_IP');
    expect(endpoint).toContain('HG_MCP_FAIL_GLOBAL_LIMIT');
    expect(lib).toContain('const HG_MCP_FAIL_GLOBAL_LIMIT = 200;');
    // exact media type + exact https origin helpers, no prefix/www match
    expect(endpoint).toContain('hg_mcp_is_json_content_type(');
    expect(endpoint).toContain('hg_mcp_origin_allowed(');
    expect(endpoint).not.toContain("str_starts_with($contentType");
    expect(endpoint).not.toContain("'www.' .");
    // token itself is never stored or logged
    expect(settings).toContain("hg_set_setting('mcp_token_hash', hg_mcp_token_hash($mcpNewToken))");
    expect(endpoint + settings).not.toMatch(/error_log\([^)]*token/i);
  });

  it('no CORS wildcard, no session, POST only, size cap', () => {
    expect(endpoint).not.toContain('Access-Control-Allow-Origin');
    expect(endpoint).not.toContain('hg_session(');
    expect(endpoint).not.toContain('session_start');
    expect(endpoint).toContain("!== 'POST'");
    expect(endpoint).toContain('HG_MCP_MAX_BODY');
  });

  it('JSON-RPC surface: initialize/ping/tools/list/tools/call + errors', () => {
    for (const m of ["case 'initialize':", "case 'ping':", "case 'tools/list':", "case 'tools/call':"]) {
      expect(endpoint).toContain(m);
    }
    expect(endpoint).toContain('-32700'); // parse error
    expect(endpoint).toContain('-32601'); // method not found
    expect(endpoint).toContain('-32602'); // invalid params / unknown tool
    expect(endpoint).toContain('structuredContent');
    expect(endpoint).toContain("'isError' => true");
  });

  it('tools never leak secrets; delete only resolved', () => {
    const settingsGet = endpoint.slice(endpoint.indexOf("case 'settings_get':"), endpoint.indexOf("case 'report_email_set':"));
    expect(settingsGet).toContain("'report_email_set' => hg_report_email() !== ''");
    expect(settingsGet).not.toContain('hg_report_email() ===');
    expect(settingsGet).not.toMatch(/'report_email' =>/);
    expect(endpoint).toContain("DELETE FROM hg_reports WHERE id = ? AND status = 'resolved'");
    // report rows select explicit columns — the visitor hash never leaves
    expect(endpoint).toContain("$cols = 'id, ts, path, category, message, email, status';");
  });

  it('audit stamp: only a validated tools/call, throttled, never initialize/ping/list', () => {
    const callAt = endpoint.indexOf("case 'tools/call':");
    const stampAt = endpoint.indexOf("hg_set_setting('mcp_last_used_at'");
    const toolFnAt = endpoint.indexOf('function hg_mcp_call_tool');
    expect(stampAt).toBeGreaterThan(callAt);
    expect(stampAt).toBeLessThan(toolFnAt);
    // exactly one stamp site (used_at + tool), guarded by the throttle helper
    expect(endpoint.match(/hg_set_setting\('mcp_last_/g)).toHaveLength(2);
    expect(endpoint).toContain('hg_mcp_audit_should_stamp(');
    // no generic per-method stamp before the switch
    expect(endpoint.slice(0, endpoint.indexOf('switch ($method)'))).not.toContain("hg_set_setting('mcp_last_");
  });

  it('settings card: copy buttons, config snippet, inputs 16px, CSP-safe confirms', () => {
    const adminJs = src('public/admin/assets/admin.js');
    // copy buttons wired by data-copy-target to endpoint / token / snippet
    expect(settings).toContain('data-copy-target="mcp-endpoint-url"');
    expect(settings).toContain('data-copy-target="mcp-token"');
    expect(settings).toContain('data-copy-target="mcp-config-snippet"');
    expect(settings).toContain('id="mcp-config-snippet"');
    expect(settings).toContain('mcpServers');
    expect(settings).toContain('${HELLAGAPE_MCP_TOKEN}');
    expect(settings).toContain('aria-live="polite"');
    // all inputs 16px (iOS Safari focus-zoom floor): MCP card inline
    // styles, the cron field, and the admin.css base rule for the rest
    const card = settings.slice(settings.indexOf('MCP control'), settings.indexOf('<h2>Data</h2>'));
    expect(card).not.toContain('11.5px');
    expect(card).not.toContain('font-size:14px');
    expect(card).toContain('id="mcp-token"');
    expect(card.match(/font-size:16px/g)?.length).toBeGreaterThanOrEqual(3);
    expect(settings).not.toMatch(/<input[^>]*font-size:(?!16px)/);
    expect(settings).not.toMatch(/<textarea[^>]*font-size:(?!16px)/);
    const adminCss = src('public/admin/assets/admin.css');
    expect(adminCss).toContain('input, select, textarea { font-size: 16px; }');
    expect(adminCss).not.toMatch(/input\[type=text\][^}]*font-size: 13px/);
    // clipboard with fallback in admin.js, and handlers must register on
    // pages with no chart (Settings has none) — no early return before them
    expect(adminJs).toContain('navigator.clipboard');
    expect(adminJs).toContain('data-copy-target');
    expect(adminJs).not.toContain('if (!node) return;');
    expect(adminJs.indexOf('data-copy-target')).toBeGreaterThan(-1);
    // inline onclick is blocked by the admin CSP; confirms go via data-confirm
    expect(card).not.toContain('onclick=');
    expect(card).toContain('data-confirm=');
    expect(adminJs).toContain('event.submitter');
  });

  it('migration v3 adds the throttle table; settings card is CSRF + show-once', () => {
    expect(bootstrap).toContain('const HG_SCHEMA_VERSION = 3;');
    expect(bootstrap).toContain('CREATE TABLE IF NOT EXISTS hg_mcp_attempts');
    expect(settings).toContain('MCP control');
    expect(settings).toContain('value="mcp_generate"');
    expect(settings).toContain('value="mcp_revoke"');
    expect(settings).toContain('shown once only');
    expect(settings).toContain('/api/mcp.php');
    // both actions run inside the existing CSRF-checked POST handler
    expect(settings.indexOf('hg_csrf_check();')).toBeLessThan(settings.indexOf("action === 'mcp_generate'"));
  });
});

// Behavioral test: no pdo_sqlite/pdo_mysql on this box, so the real
// endpoint + real admin/inc/mcp.php run under PHP's built-in server
// against a stub DB layer (fake PDO + file-backed hg_settings) in a
// temp fixture tree. Tools actually execute; state is asserted on disk.
describe.skipIf(!hasPhp)('MCP tools executed end-to-end (stub DB layer)', () => {
  const token = 'hg_mcp_' + 'a'.repeat(64);
  const port = 18742;
  const base = `http://127.0.0.1:${port}/api/mcp.php`;
  let server: ChildProcess;
  let dir = '';
  let statePath = '';

  const readState = () => JSON.parse(fs.readFileSync(statePath, 'utf8'));
  const writeState = (s: any) => fs.writeFileSync(statePath, JSON.stringify(s));

  async function rpc(method: string, params: any = {}, tok: string | null = token, id: any = 1) {
    const body: any = { jsonrpc: '2.0', method, params };
    if (id !== 'omit') body.id = id;
    const res = await fetch(base, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
      },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, json: text ? JSON.parse(text) : null };
  }
  const callTool = (name: string, args: any = {}) => rpc('tools/call', { name, arguments: args });

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hg-mcp-fixture-'));
    statePath = path.join(dir, 'state.json');
    writeState({
      settings: {
        mcp_token_hash: crypto.createHash('sha256').update(token).digest('hex'),
        report_email: 'owner@example.com',
        schema_version: '3',
      },
      reports: [
        { id: 1, ts: '2026-12-18 01:00:00', path: '/qr-code-generator/', category: 'broken', message: 'QR fails', email: 'visitor@example.com', status: 'open' },
        { id: 2, ts: '2026-12-17 01:00:00', path: '/word-counter/', category: 'broken', message: 'fixed one', email: null, status: 'resolved' },
        { id: 3, ts: '2026-12-18 02:00:00', path: '/pdf-annotate/', category: 'other', message: 'still open', email: null, status: 'open' },
      ],
      tools: [
        { slug: 'qr-code-generator', name: 'QR Code Generator', category: 'qr', category_name: 'QR Codes' },
        { slug: 'word-counter', name: 'Word Counter', category: 'text', category_name: 'Text' },
      ],
      attempts: 0,
      attempt_hashes: [] as string[],
    });
    fs.mkdirSync(path.join(dir, 'api'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'admin/inc'), { recursive: true });
    fs.copyFileSync('public/api/mcp.php', path.join(dir, 'api/mcp.php'));
    fs.copyFileSync('public/admin/inc/mcp.php', path.join(dir, 'admin/inc/mcp.php'));
    fs.writeFileSync(path.join(dir, 'admin/inc/bootstrap.php'), `<?php
declare(strict_types=1);
const HG_ADMIN_ROOT = __DIR__ . '/..';
function hg_test_state_path(): string { return (string) getenv('HG_MCP_TEST_STATE'); }
function hg_test_state(): array { return json_decode((string) file_get_contents(hg_test_state_path()), true); }
function hg_test_save(array $s): void { file_put_contents(hg_test_state_path(), json_encode($s)); }
function hg_config(): array { return ['site_url' => 'https://hellagape.com', 'app_secret' => 'test', 'cron_key' => 'test', 'db' => []]; }
function hg_migrate(): void {}
function hg_setting(string $k, ?string $d = null): ?string { $s = hg_test_state(); return $s['settings'][$k] ?? $d; }
function hg_set_setting(string $k, string $v): void { $s = hg_test_state(); $s['settings'][$k] = $v; hg_test_save($s); }
function hg_report_email(): string { $e = trim((string) (hg_setting('report_email') ?? '')); return filter_var($e, FILTER_VALIDATE_EMAIL) !== false ? $e : ''; }
function hg_ip_hash(): string { return str_repeat('0', 64); }
class HgFakeStatement extends PDOStatement {
    public array $rows = []; public mixed $column = false; public int $affected = 0;
    public function __construct(private string $sql) {}
    public function execute(?array $params = null): bool {
        $params = $params ?? []; $s = hg_test_state(); $sql = $this->sql;
        if (str_contains($sql, 'FROM hg_mcp_attempts')) {
            $hashes = $s['attempt_hashes'] ?? [];
            $this->rows = [['total' => count($hashes), 'mine' => count(array_filter($hashes, fn($h) => $h === ($params[0] ?? null)))]];
            $this->column = $this->rows[0]['mine'];
        }
        elseif (str_contains($sql, 'INSERT INTO hg_mcp_attempts')) { $s['attempts']++; $s['attempt_hashes'][] = $params[0]; hg_test_save($s); $this->affected = 1; }
        elseif (str_contains($sql, 'DELETE FROM hg_mcp_attempts')) { $this->affected = 0; }
        elseif (str_contains($sql, 'GROUP BY status')) {
            $counts = [];
            foreach ($s['reports'] as $r) { $counts[$r['status']] = ($counts[$r['status']] ?? 0) + 1; }
            foreach ($counts as $status => $n) { $this->rows[] = ['status' => $status, 'n' => $n]; }
        } elseif (str_contains($sql, 'FROM hg_reports WHERE status = ?') || str_contains($sql, 'FROM hg_reports ORDER BY')) {
            $rows = $s['reports'];
            if (str_contains($sql, 'WHERE status = ?')) { $rows = array_values(array_filter($rows, fn($r) => $r['status'] === $params[0])); }
            usort($rows, fn($a, $b) => strcmp($b['ts'], $a['ts']));
            if (preg_match('/LIMIT (\\d+)/', $sql, $m)) { $rows = array_slice($rows, 0, (int) $m[1]); }
            $this->rows = $rows;
        } elseif (str_contains($sql, 'UPDATE hg_reports SET status')) {
            foreach ($s['reports'] as &$r) {
                if ($r['id'] === (int) $params[1] && $r['status'] !== $params[0]) { $r['status'] = $params[0]; $this->affected = 1; }
            }
            unset($r); hg_test_save($s);
        } elseif (str_contains($sql, 'SELECT status FROM hg_reports')) {
            foreach ($s['reports'] as $r) { if ($r['id'] === (int) $params[0]) { $this->column = $r['status']; } }
        } elseif (str_contains($sql, 'DELETE FROM hg_reports')) {
            $before = count($s['reports']);
            $s['reports'] = array_values(array_filter($s['reports'], fn($r) => !($r['id'] === (int) $params[0] && $r['status'] === 'resolved')));
            $this->affected = $before - count($s['reports']); hg_test_save($s);
        } elseif (str_contains($sql, 'COUNT(*) FROM hg_tools')) { $this->column = count($s['tools']); }
        elseif (str_contains($sql, 'FROM hg_tools')) {
            $needle = trim((string) $params[0], '%');
            $this->rows = array_values(array_filter($s['tools'], fn($t) => str_contains(strtolower($t['name'] . ' ' . $t['slug'] . ' ' . $t['category_name']), $needle)));
        }
        return true;
    }
    public function fetchColumn(int $column = 0): mixed { return $this->column; }
    public function fetch(int $mode = PDO::FETCH_DEFAULT, int $cursorOrientation = PDO::FETCH_ORI_NEXT, int $cursorOffset = 0): mixed { return $this->rows[0] ?? false; }
    public function fetchAll(int $mode = PDO::FETCH_DEFAULT, mixed ...$args): array { return $this->rows; }
    public function rowCount(): int { return $this->affected; }
}
class HgFakePdo extends PDO {
    public function __construct() {}
    public function prepare(string $query, ?array $options = null): PDOStatement|false { return new HgFakeStatement($query); }
    public function query(string $query, ?int $fetchMode = null, mixed ...$args): PDOStatement|false {
        $stmt = new HgFakeStatement($query); $stmt->execute([]); return $stmt;
    }
}
function hg_db(): PDO { return new HgFakePdo(); }
`);
    fs.writeFileSync(path.join(dir, 'admin/inc/queries.php'), `<?php
declare(strict_types=1);
function hg_views_summary(string $f, string $t): array { return ['views' => 100, 'visitors' => 40]; }
function hg_bot_share(string $f, string $t): array { return ['humans' => 80, 'bots' => 20]; }
function hg_tool_run_summary(string $f, string $t): array { return ['runs' => 25, 'pages' => 9]; }
function hg_demand_summary(string $f, string $t): array { return ['searches' => 12, 'zero' => 3]; }
function hg_referrer_groups(string $f, string $t): array { return [['group' => 'google', 'views' => 50]]; }
function hg_tool_rows(string $f, string $t, string $o = 'views', int $l = 200): array {
    return [['slug' => 'qr-code-generator', 'views' => 60, 'visitors' => 30, 'runs' => 15, 'run_visitors' => 12, 'run_rate' => 0.5]];
}
function hg_site_searches(string $f, string $t, int $l = 15): array { return [['term' => 'qr', 'n' => 5, 'results' => 2]]; }
function hg_demand_rows(string $f, string $t, int $m = 0, int $l = 40): array { return [['term' => 'nope', 'n' => 3, 'results' => 0]]; }
`);
    server = spawn('php', ['-S', `127.0.0.1:${port}`, '-t', dir], {
      stdio: 'ignore',
      env: { ...process.env, HG_MCP_TEST_STATE: statePath },
    });
    for (let i = 0; i < 50; i++) {
      try { await fetch(base); return; } catch { await new Promise((r) => setTimeout(r, 100)); }
    }
    throw new Error('fixture php server did not start');
  });
  afterAll(() => { server?.kill(); if (dir) fs.rmSync(dir, { recursive: true, force: true }); });

  it('auth + audit gating: 401 wrong token; initialize/ping/list/unknown-tool do not stamp', async () => {
    expect((await rpc('ping', {}, 'hg_mcp_' + 'b'.repeat(64))).status).toBe(401);
    expect((await rpc('ping', {}, null)).status).toBe(401);
    const init = await rpc('initialize', { protocolVersion: '2025-03-26' });
    expect(init.json.result.protocolVersion).toBe('2025-03-26');
    expect((await rpc('ping')).json.result).toEqual({});
    expect((await rpc('tools/list')).json.result.tools).toHaveLength(11);
    expect((await rpc('notifications/initialized', {}, token, 'omit')).status).toBe(202);
    const unknown = await callTool('no_such_tool');
    expect(unknown.json.error.code).toBe(-32602);
    const s = readState();
    expect(s.settings.mcp_last_used_at).toBeUndefined();
    expect(s.settings.mcp_last_tool).toBeUndefined();
  });

  it('tools/call stamps, same-tool repeat inside 60s is throttled, tool change stamps', async () => {
    const list = await callTool('reports_list', { status: 'open' });
    expect(list.json.result.isError).toBe(false);
    expect(list.json.result.structuredContent.count).toBe(2);
    expect(list.json.result.structuredContent.reports[0].url).toContain('https://hellagape.com/');
    let s = readState();
    expect(s.settings.mcp_last_tool).toBe('reports_list');
    expect(s.settings.mcp_last_used_at).toBeTruthy();

    // Pin a recent stamp; a same-tool call must not rewrite it.
    const pinned = new Date(Date.now() - 10_000).toISOString();
    s.settings.mcp_last_used_at = pinned; writeState(s);
    await callTool('reports_list', { status: 'open' });
    expect(readState().settings.mcp_last_used_at).toBe(pinned);

    // A different tool always stamps, even inside the window.
    const status = await callTool('site_status');
    expect(status.json.result.structuredContent.reports_open).toBe(2);
    expect(status.json.result.structuredContent.report_email_set).toBe(true);
    s = readState();
    expect(s.settings.mcp_last_tool).toBe('site_status');
    expect(s.settings.mcp_last_used_at).not.toBe(pinned);

    // Same tool after the window stamps again.
    const stale = new Date(Date.now() - 120_000).toISOString();
    s.settings.mcp_last_used_at = stale; writeState(s);
    await callTool('site_status');
    expect(readState().settings.mcp_last_used_at).not.toBe(stale);
  });

  it('tool bodies execute: resolve/delete guards, email set, search, analytics, arg errors', async () => {
    expect((await callTool('report_resolve', { id: 1 })).json.result.structuredContent)
      .toEqual({ id: 1, status: 'resolved', changed: true });
    expect((await callTool('report_resolve', { id: 1 })).json.result.structuredContent.changed).toBe(false);
    expect((await callTool('report_delete_resolved', { id: 3 })).json.result.isError).toBe(true); // open: refused
    expect((await callTool('report_delete_resolved', { id: 2 })).json.result.structuredContent.deleted).toBe(true);
    expect(readState().reports.map((r: any) => r.id).sort()).toEqual([1, 3]);

    expect((await callTool('report_email_set', { email: 'not-an-email' })).json.result.isError).toBe(true);
    expect((await callTool('report_email_set', { email: 'new@example.com' })).json.result.structuredContent.report_email_set).toBe(true);
    expect(readState().settings.report_email).toBe('new@example.com');
    const settingsGet = await callTool('settings_get');
    expect(settingsGet.json.result.structuredContent.report_email_set).toBe(true);
    expect(JSON.stringify(settingsGet.json)).not.toContain('new@example.com');

    const search = await callTool('tools_search', { query: 'qr' });
    expect(search.json.result.structuredContent.tools[0].slug).toBe('qr-code-generator');
    const analytics = await callTool('analytics_summary', { days: 7 });
    expect(analytics.json.result.structuredContent).toMatchObject({ days: 7, views: 100, tool_runs: 25, zero_result_searches: 3 });
    expect((await callTool('top_tools', { days: 7 })).json.result.structuredContent.tools[0].views).toBe(60);
    expect((await callTool('searches', { days: 7 })).json.result.structuredContent.zero_result[0].term).toBe('nope');
    expect((await callTool('reports_list', { bogus: 1 })).json.result.isError).toBe(true);
    expect((await callTool('report_reopen', { id: 1 })).json.result.structuredContent.status).toBe('open');
  });

  it('throttle: XFF spoof cannot rotate the bucket; global cap trips; exact origin/content-type', async () => {
    const raw = (headers: Record<string, string>) => fetch(base, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}`, ...headers },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    // exact origin: https + exact host passes; http / www / port rejected
    expect((await raw({ Origin: 'https://hellagape.com' })).status).toBe(200);
    for (const origin of ['http://hellagape.com', 'https://www.hellagape.com', 'https://hellagape.com:8443']) {
      expect((await raw({ Origin: origin })).status).toBe(403);
    }
    expect((await raw({ 'Content-Type': 'application/jsonx' })).status).toBe(415);

    // Peer bucket full (20 failures from 127.0.0.1, secret 'test'):
    // rotating spoofed X-Forwarded-For must NOT escape the 429, even
    // with the valid token (throttle is checked before auth).
    const peerKey = crypto.createHmac('sha256', 'test').update('mcp-throttle|127.0.0.1').digest('hex');
    let s = readState(); s.attempt_hashes = Array(20).fill(peerKey); writeState(s);
    expect((await raw({ 'X-Forwarded-For': '198.51.100.9' })).status).toBe(429);
    expect((await raw({ 'X-Forwarded-For': '198.51.100.10', 'CF-Connecting-IP': '198.51.100.11' })).status).toBe(429);

    // Global cap: 200 failures from other peers throttles everyone.
    s = readState(); s.attempt_hashes = Array(200).fill('f'.repeat(64)); writeState(s);
    expect((await raw({})).status).toBe(429);

    // Below both caps the valid token works again; a failed auth is
    // recorded under the REMOTE_ADDR key, not the spoofed XFF.
    s = readState(); s.attempt_hashes = []; writeState(s);
    expect((await raw({})).status).toBe(200);
    const bad = await fetch(base, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wrong', 'X-Forwarded-For': '198.51.100.99' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    expect(bad.status).toBe(401);
    expect(readState().attempt_hashes).toEqual([peerKey]);
  });
});
