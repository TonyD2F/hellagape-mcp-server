<?php
/**
 * Hellagape MCP endpoint — Streamable HTTP transport, JSON-RPC 2.0,
 * protocol 2025-03-26 (stateless: no session id, JSON responses only).
 *
 * Tony asked for MCP control of his own site on 2026-12-18; this
 * supersedes the Dec 15 removal of the earlier agent hub. It is a fresh,
 * minimal implementation — see docs/mcp.md for connect instructions.
 *
 * Security contract:
 *   - DISABLED until Tony generates a token in Admin → Settings → MCP.
 *     Only the token's SHA-256 hash lives in hg_settings
 *     (`mcp_token_hash`); verification is constant-time.
 *   - Bearer auth on every request, including initialize and ping.
 *     Failures are throttled per REMOTE_ADDR hash (never the spoofable
 *     X-Forwarded-For) plus a global cap across all sources
 *     (hg_mcp_attempts; no raw IPs stored).
 *   - POST only, 64 KiB body cap, exact application/json media type
 *     required, no CORS headers at all (a present browser Origin must
 *     be exactly https://<site host> — DNS-rebinding guard; real MCP
 *     clients send no Origin).
 *   - No PHP session is started (bootstrap only starts one on demand,
 *     and this file never asks). No cookies are set.
 *   - Tools are scoped to Tony's own data: reports, analytics,
 *     catalogue search, and the report-email setting. No secrets are
 *     ever returned (settings_get reports only whether values are set).
 *   - Audit is deliberately simple: hg_settings `mcp_last_used_at` /
 *     `mcp_last_tool` are stamped only for a validated tools/call
 *     (never initialize/ping/tools/list/notifications), throttled to
 *     one write per HG_MCP_AUDIT_THROTTLE_SEC for repeat same-tool
 *     calls; a tool change always stamps.
 */

declare(strict_types=1);

require __DIR__ . '/../admin/inc/bootstrap.php';
require __DIR__ . '/../admin/inc/queries.php';
require __DIR__ . '/../admin/inc/mcp.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex, nofollow');
// Deliberately no Access-Control-* headers: this is not a browser API.

/** Send a JSON-RPC result and stop. */
function hg_mcp_result(mixed $id, mixed $result, int $status = 200): never
{
    http_response_code($status);
    echo json_encode(
        ['jsonrpc' => '2.0', 'id' => $id, 'result' => $result],
        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
    );
    exit;
}

/** Send a JSON-RPC error and stop. Messages are generic — no internals. */
function hg_mcp_error(mixed $id, int $code, string $message, int $status = 200): never
{
    http_response_code($status);
    echo json_encode(
        ['jsonrpc' => '2.0', 'id' => $id, 'error' => ['code' => $code, 'message' => $message]],
        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
    );
    exit;
}

/** Tool-level failure: MCP wants these as isError results, not protocol errors. */
function hg_mcp_tool_error(mixed $id, string $message): never
{
    hg_mcp_result($id, [
        'content' => [['type' => 'text', 'text' => $message]],
        'isError' => true,
    ]);
}

/** Successful tool call: text block for humans + structuredContent for machines. */
function hg_mcp_tool_result(mixed $id, array $data): never
{
    hg_mcp_result($id, [
        'content' => [[
            'type' => 'text',
            'text' => (string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT),
        ]],
        'structuredContent' => $data,
        'isError' => false,
    ]);
}

/* -------------------------------------------------------------------------
 * Transport guards
 * ---------------------------------------------------------------------- */

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    hg_mcp_error(null, -32600, 'Method not allowed: POST only', 405);
}

if (!hg_mcp_is_json_content_type($_SERVER['CONTENT_TYPE'] ?? null)) {
    hg_mcp_error(null, -32600, 'Content-Type must be application/json', 415);
}

if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > HG_MCP_MAX_BODY) {
    hg_mcp_error(null, -32600, 'Request body too large', 413);
}

// DNS-rebinding guard (MCP Streamable HTTP spec): a present browser
// Origin must be exactly https://<site host>; non-browser MCP clients
// send no Origin at all.
$origin = $_SERVER['HTTP_ORIGIN'] ?? null;
if (is_string($origin) && $origin !== '') {
    try {
        $siteUrl = (string) hg_config()['site_url'];
    } catch (Throwable) {
        $siteUrl = '';
    }
    if (!hg_mcp_origin_allowed($origin, $siteUrl)) {
        hg_mcp_error(null, -32600, 'Forbidden origin', 403);
    }
}

/* -------------------------------------------------------------------------
 * Auth — before body parsing, so unauthenticated callers learn nothing
 * about the payload handling. Disabled (no stored hash) and wrong-token
 * are indistinguishable: both are a generic 401.
 * ---------------------------------------------------------------------- */

try {
    hg_migrate();
    $pdo = hg_db();
    $storedHash = hg_setting('mcp_token_hash');
} catch (Throwable $error) {
    error_log('mcp: storage unavailable: ' . $error->getMessage());
    hg_mcp_error(null, -32603, 'Storage unavailable', 503);
}

// Throttle key: REMOTE_ADDR only. The analytics IP hash trusts X-Forwarded-For,
// which any direct caller can spoof to rotate buckets — never use it
// (or any forwarded header) for auth throttling.
try {
    $appSecret = (string) hg_config()['app_secret'];
} catch (Throwable) {
    $appSecret = '';
}
$ipHash = hg_mcp_throttle_key(
    is_string($_SERVER['REMOTE_ADDR'] ?? null) ? $_SERVER['REMOTE_ADDR'] : null,
    $appSecret
);
try {
    // One query, both caps: this peer, and all sources combined (the
    // global cap bounds distributed guessing and table growth).
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total,
                COALESCE(SUM(ip_hash = ?), 0) AS mine
           FROM hg_mcp_attempts
          WHERE ts > UTC_TIMESTAMP() - INTERVAL ' . HG_MCP_FAIL_WINDOW_MIN . ' MINUTE'
    );
    $stmt->execute([$ipHash]);
    $counts = $stmt->fetch();
    if (!is_array($counts)
        || (int) ($counts['mine'] ?? 0) >= HG_MCP_FAIL_LIMIT
        || (int) ($counts['total'] ?? 0) >= HG_MCP_FAIL_GLOBAL_LIMIT
    ) {
        header('Retry-After: ' . (HG_MCP_FAIL_WINDOW_MIN * 60));
        hg_mcp_error(null, -32000, 'Too many failed attempts; try again later', 429);
    }
} catch (Throwable $error) {
    error_log('mcp: throttle check failed: ' . $error->getMessage());
    hg_mcp_error(null, -32603, 'Storage unavailable', 503);
}

$authHeader = $_SERVER['HTTP_AUTHORIZATION']
    ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION']
    ?? null;
if ($authHeader === null && function_exists('getallheaders')) {
    foreach ((array) getallheaders() as $name => $value) {
        if (strtolower((string) $name) === 'authorization') {
            $authHeader = (string) $value;
            break;
        }
    }
}

if (!hg_mcp_token_verify(hg_mcp_bearer_token(is_string($authHeader) ? $authHeader : null), $storedHash)) {
    try {
        $pdo->prepare('INSERT INTO hg_mcp_attempts (ip_hash, ts) VALUES (?, UTC_TIMESTAMP())')
            ->execute([$ipHash]);
        // Opportunistic global prune so the table cannot grow unbounded.
        $pdo->prepare('DELETE FROM hg_mcp_attempts WHERE ts < UTC_TIMESTAMP() - INTERVAL 1 DAY')
            ->execute();
    } catch (Throwable) {
        // Throttle bookkeeping must never mask the 401.
    }
    header('WWW-Authenticate: Bearer realm="hellagape-mcp"');
    hg_mcp_error(null, -32001, 'Unauthorized', 401);
}

/* -------------------------------------------------------------------------
 * JSON-RPC envelope
 * ---------------------------------------------------------------------- */

$raw = file_get_contents('php://input', false, null, 0, HG_MCP_MAX_BODY + 1);
if (!is_string($raw) || strlen($raw) > HG_MCP_MAX_BODY) {
    hg_mcp_error(null, -32600, 'Request body too large', 413);
}
$request = json_decode($raw, true);
if (!is_array($request)) {
    hg_mcp_error(null, -32700, 'Parse error', 400);
}
if (array_is_list($request)) {
    hg_mcp_error(null, -32600, 'Batch requests are not supported', 400);
}

$id = $request['id'] ?? null;
if ($id !== null && !is_string($id) && !is_int($id)) {
    hg_mcp_error(null, -32600, 'Invalid id', 400);
}
$method = $request['method'] ?? null;
if (($request['jsonrpc'] ?? null) !== '2.0' || !is_string($method) || $method === '') {
    hg_mcp_error($id, -32600, 'Invalid Request', 400);
}
$params = $request['params'] ?? [];
if (!is_array($params) || ($params !== [] && array_is_list($params))) {
    hg_mcp_error($id, -32602, 'Invalid params', 400);
}
$isNotification = !array_key_exists('id', $request);

if ($isNotification) {
    // notifications/initialized and friends: accepted, no body.
    http_response_code(202);
    exit;
}

switch ($method) {
    case 'initialize':
        $asked = is_string($params['protocolVersion'] ?? null) ? (string) $params['protocolVersion'] : '';
        hg_mcp_result($id, [
            'protocolVersion' => in_array($asked, HG_MCP_PROTOCOLS, true) ? $asked : HG_MCP_PROTOCOL,
            'capabilities' => ['tools' => ['listChanged' => false]],
            'serverInfo' => ['name' => 'hellagape', 'title' => 'Hellagape Tools', 'version' => '1.0.0'],
            'instructions' => 'Control for hellagape.com: broken-tool reports (fix user-submitted errors first), '
                . 'analytics, catalogue search, and the report-email setting.',
        ]);

    case 'ping':
        hg_mcp_result($id, new stdClass());

    case 'tools/list':
        hg_mcp_result($id, ['tools' => hg_mcp_tools()]);

    case 'tools/call':
        $name = $params['name'] ?? null;
        $args = $params['arguments'] ?? [];
        if (!is_string($name) || !in_array($name, hg_mcp_tool_names(), true)) {
            hg_mcp_error($id, -32602, 'Unknown tool');
        }
        if (!is_array($args) || ($args !== [] && array_is_list($args))) {
            hg_mcp_error($id, -32602, 'Invalid arguments');
        }
        // Schemas say additionalProperties: false — enforce it server-side.
        foreach (hg_mcp_tools() as $tool) {
            if ($tool['name'] === $name) {
                $allowed = is_array($tool['inputSchema']['properties'])
                    ? array_keys($tool['inputSchema']['properties'])
                    : [];
                $unknown = array_diff(array_keys($args), $allowed);
                if ($unknown !== []) {
                    hg_mcp_tool_error($id, 'unknown argument: ' . implode(', ', $unknown));
                }
                break;
            }
        }
        // Audit stamp: validated tools/call only (initialize/ping/
        // tools/list/notifications never stamp), throttled so repeat
        // same-tool calls don't write to the DB every time.
        try {
            if (hg_mcp_audit_should_stamp(
                hg_setting('mcp_last_used_at'),
                hg_setting('mcp_last_tool'),
                $name,
                time()
            )) {
                hg_set_setting('mcp_last_used_at', gmdate('c'));
                hg_set_setting('mcp_last_tool', $name);
            }
        } catch (Throwable) {
            // Audit must never break a call.
        }
        try {
            hg_mcp_tool_result($id, hg_mcp_call_tool($name, $args));
        } catch (InvalidArgumentException $error) {
            hg_mcp_tool_error($id, $error->getMessage());
        } catch (Throwable $error) {
            error_log('mcp: tool ' . $name . ' failed: ' . $error->getMessage());
            hg_mcp_tool_error($id, 'Tool failed; check the server error log.');
        }

    default:
        hg_mcp_error($id, -32601, 'Method not found');
}

/* -------------------------------------------------------------------------
 * Tool implementations. All SQL is bound; LIMITs are clamped ints.
 * ---------------------------------------------------------------------- */

/** @return array{0: string, 1: string, 2: int} [from, to, days] in UTC. */
function hg_mcp_range(array $args): array
{
    $days = hg_mcp_int_arg($args, 'days', 30, 1, 90);
    $to = gmdate('Y-m-d');
    $from = gmdate('Y-m-d', strtotime($to . ' -' . ($days - 1) . ' days'));
    return [$from, $to, $days];
}

/** Cast numeric strings from PDO so clients get real numbers. */
function hg_mcp_num_rows(array $rows, array $intKeys, array $floatKeys = []): array
{
    foreach ($rows as &$row) {
        foreach ($intKeys as $key) {
            if (isset($row[$key])) {
                $row[$key] = (int) $row[$key];
            }
        }
        foreach ($floatKeys as $key) {
            if (isset($row[$key])) {
                $row[$key] = round((float) $row[$key], 4);
            }
        }
    }
    unset($row);
    return $rows;
}

function hg_mcp_report_counts(): array
{
    $counts = ['open' => 0, 'resolved' => 0];
    foreach (hg_db()->query('SELECT status, COUNT(*) AS n FROM hg_reports GROUP BY status')->fetchAll() as $row) {
        $counts[(string) $row['status']] = (int) $row['n'];
    }
    return $counts;
}

function hg_mcp_call_tool(string $name, array $args): array
{
    $pdo = hg_db();
    $siteUrl = rtrim((string) hg_config()['site_url'], '/');

    switch ($name) {
        case 'site_status':
            $reports = hg_mcp_report_counts();
            return [
                'site_url' => $siteUrl,
                'schema_version' => (int) (hg_setting('schema_version') ?? 0),
                'tools_in_catalogue' => (int) $pdo->query('SELECT COUNT(*) FROM hg_tools')->fetchColumn(),
                'reports_open' => $reports['open'],
                'reports_resolved' => $reports['resolved'],
                'report_email_set' => hg_report_email() !== '',
                'mcp_enabled' => (hg_setting('mcp_token_hash') ?? '') !== '',
                'mcp_last_used_at' => hg_setting('mcp_last_used_at'),
                'installed_at' => hg_setting('installed_at'),
            ];

        case 'reports_list':
            $status = hg_mcp_string_arg($args, 'status', 16, false);
            $status = $status === '' ? 'open' : $status;
            if (!in_array($status, ['open', 'resolved', 'all'], true)) {
                throw new InvalidArgumentException('status must be open, resolved, or all');
            }
            $limit = hg_mcp_int_arg($args, 'limit', 20, 1, 100);
            $cols = 'id, ts, path, category, message, email, status';
            if ($status === 'all') {
                $stmt = $pdo->prepare(
                    "SELECT $cols FROM hg_reports ORDER BY (status = 'open') DESC, ts DESC LIMIT $limit"
                );
                $stmt->execute();
            } else {
                $stmt = $pdo->prepare("SELECT $cols FROM hg_reports WHERE status = ? ORDER BY ts DESC LIMIT $limit");
                $stmt->execute([$status]);
            }
            $rows = hg_mcp_num_rows($stmt->fetchAll(), ['id']);
            foreach ($rows as &$row) {
                $row['url'] = $siteUrl . $row['path'];
            }
            unset($row);
            return ['status' => $status, 'count' => count($rows), 'reports' => $rows];

        case 'report_resolve':
        case 'report_reopen':
            $reportId = hg_mcp_int_arg($args, 'id', 0, 1, PHP_INT_MAX);
            $status = $name === 'report_resolve' ? 'resolved' : 'open';
            $stmt = $pdo->prepare('UPDATE hg_reports SET status = ? WHERE id = ? AND status <> ?');
            $stmt->execute([$status, $reportId, $status]);
            $changed = $stmt->rowCount() > 0;
            if (!$changed) {
                $check = $pdo->prepare('SELECT status FROM hg_reports WHERE id = ?');
                $check->execute([$reportId]);
                $current = $check->fetchColumn();
                if ($current === false) {
                    throw new InvalidArgumentException("report $reportId not found");
                }
            }
            return ['id' => $reportId, 'status' => $status, 'changed' => $changed];

        case 'report_delete_resolved':
            $reportId = hg_mcp_int_arg($args, 'id', 0, 1, PHP_INT_MAX);
            $stmt = $pdo->prepare("DELETE FROM hg_reports WHERE id = ? AND status = 'resolved'");
            $stmt->execute([$reportId]);
            if ($stmt->rowCount() === 0) {
                $check = $pdo->prepare('SELECT status FROM hg_reports WHERE id = ?');
                $check->execute([$reportId]);
                $current = $check->fetchColumn();
                throw new InvalidArgumentException(
                    $current === false
                        ? "report $reportId not found"
                        : "report $reportId is $current; only resolved reports can be deleted"
                );
            }
            return ['id' => $reportId, 'deleted' => true];

        case 'analytics_summary':
            [$from, $to, $days] = hg_mcp_range($args);
            $views = hg_views_summary($from, $to);
            $bots = hg_bot_share($from, $to);
            $runs = hg_tool_run_summary($from, $to);
            $demand = hg_demand_summary($from, $to);
            $reports = hg_mcp_report_counts();
            return [
                'days' => $days, 'from' => $from, 'to' => $to,
                'views' => $views['views'], 'visitors' => $views['visitors'],
                'human_views' => $bots['humans'], 'bot_views' => $bots['bots'],
                'tool_runs' => $runs['runs'], 'tool_run_pages' => $runs['pages'],
                'searches' => $demand['searches'], 'zero_result_searches' => $demand['zero'],
                'reports_open' => $reports['open'], 'reports_resolved' => $reports['resolved'],
                'referrer_groups' => hg_referrer_groups($from, $to),
            ];

        case 'top_tools':
            [$from, $to, $days] = hg_mcp_range($args);
            $limit = hg_mcp_int_arg($args, 'limit', 20, 1, 100);
            $rows = hg_mcp_num_rows(
                hg_tool_rows($from, $to, 'views', $limit),
                ['views', 'visitors', 'runs', 'run_visitors'],
                ['run_rate']
            );
            foreach ($rows as &$row) {
                $row['url'] = $siteUrl . '/' . $row['slug'] . '/';
            }
            unset($row);
            return ['days' => $days, 'from' => $from, 'to' => $to, 'tools' => $rows];

        case 'searches':
            [$from, $to, $days] = hg_mcp_range($args);
            $limit = hg_mcp_int_arg($args, 'limit', 20, 1, 100);
            return [
                'days' => $days, 'from' => $from, 'to' => $to,
                'summary' => hg_demand_summary($from, $to),
                'top' => hg_mcp_num_rows(hg_site_searches($from, $to, $limit), ['n', 'results']),
                'zero_result' => hg_mcp_num_rows(hg_demand_rows($from, $to, 0, $limit), ['n', 'results']),
            ];

        case 'settings_get':
            // Non-secret by design: booleans and timestamps only. The
            // report email address and token hash never leave the server.
            return [
                'site_url' => $siteUrl,
                'report_email_set' => hg_report_email() !== '',
                'mcp_enabled' => (hg_setting('mcp_token_hash') ?? '') !== '',
                'mcp_last_used_at' => hg_setting('mcp_last_used_at'),
                'mcp_last_tool' => hg_setting('mcp_last_tool'),
                'schema_version' => (int) (hg_setting('schema_version') ?? 0),
            ];

        case 'report_email_set':
            if (!array_key_exists('email', $args)) {
                // Empty string means "off" — but only when sent on purpose.
                throw new InvalidArgumentException('email is required (empty string turns report emails off)');
            }
            $email = hg_mcp_string_arg($args, 'email', 191, false);
            if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
                throw new InvalidArgumentException('email is not a valid email address');
            }
            hg_set_setting('report_email', $email);
            return ['report_email_set' => $email !== ''];

        case 'tools_search':
            $query = hg_mcp_string_arg($args, 'query', 100);
            $limit = hg_mcp_int_arg($args, 'limit', 20, 1, 50);
            $like = '%' . hg_mcp_like_escape(mb_strtolower($query)) . '%';
            $stmt = $pdo->prepare(
                "SELECT slug, name, category, category_name FROM hg_tools
                  WHERE LOWER(name) LIKE ? ESCAPE '\\\\'
                     OR LOWER(slug) LIKE ? ESCAPE '\\\\'
                     OR LOWER(category_name) LIKE ? ESCAPE '\\\\'
                  ORDER BY (LOWER(name) LIKE ?) DESC, name ASC LIMIT $limit"
            );
            $stmt->execute([$like, $like, $like, $like]);
            $rows = $stmt->fetchAll();
            if ($rows === [] && (int) $pdo->query('SELECT COUNT(*) FROM hg_tools')->fetchColumn() === 0) {
                // Catalogue never synced: fall back to the exported index.
                $rows = hg_mcp_search_index_fallback($query, $limit);
            }
            foreach ($rows as &$row) {
                $row['url'] = $siteUrl . '/' . $row['slug'] . '/';
            }
            unset($row);
            return ['query' => $query, 'count' => count($rows), 'tools' => $rows];
    }
    throw new InvalidArgumentException('unknown tool');
}

/** Catalogue search over public/search-index.json when hg_tools is empty. */
function hg_mcp_search_index_fallback(string $query, int $limit): array
{
    $file = HG_ADMIN_ROOT . '/../search-index.json';
    if (!is_file($file)) {
        return [];
    }
    $data = json_decode((string) file_get_contents($file), true);
    if (!is_array($data)) {
        return [];
    }
    $needle = mb_strtolower($query);
    $rows = [];
    foreach ($data as $row) {
        if (!isset($row['slug'], $row['name'])) {
            continue;
        }
        $haystack = mb_strtolower(
            (string) $row['name'] . ' ' . (string) $row['slug'] . ' ' . (string) ($row['categoryName'] ?? '')
        );
        if (str_contains($haystack, $needle)) {
            $rows[] = [
                'slug' => (string) $row['slug'],
                'name' => (string) $row['name'],
                'category' => (string) ($row['category'] ?? ''),
                'category_name' => (string) ($row['categoryName'] ?? ''),
            ];
            if (count($rows) >= $limit) {
                break;
            }
        }
    }
    return $rows;
}
