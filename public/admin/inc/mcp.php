<?php
/**
 * Hellagape MCP — shared, dependency-free helpers.
 *
 * Loaded by the MCP endpoint (public/api/mcp.php) and by Admin → Settings
 * (token generate / rotate / revoke). Everything here is pure except token
 * generation, so it can be unit-tested from the CLI without a database:
 * tests/mcp-endpoint-2026-12-18.test.ts runs it through `php -r`.
 *
 * Token model (Tony, 2026-12-18 — fresh request, supersedes the Dec 15
 * removal of the earlier agent hub):
 *   - The endpoint is DISABLED until Tony generates a token in
 *     Admin → Settings. Nothing here creates one implicitly.
 *   - Only the SHA-256 hash of the token is stored, in hg_settings under
 *     `mcp_token_hash` (database, so archive deploys cannot wipe or leak
 *     it). The token itself is 256 bits of randomness, so a fast hash is
 *     the right tool here — unlike a human password, it cannot be
 *     brute-forced or dictionary-attacked, and verification must stay
 *     cheap enough to run on every request.
 *   - Verification is constant-time (hash_equals) and fails closed on
 *     empty / malformed input on either side.
 */

declare(strict_types=1);

const HG_MCP_PROTOCOL = '2025-03-26';
/** Protocol revisions this server can speak; initialize echoes a match. */
const HG_MCP_PROTOCOLS = ['2025-03-26', '2024-11-05'];
const HG_MCP_TOKEN_PREFIX = 'hg_mcp_';
const HG_MCP_MAX_BODY = 65536;          // 64 KiB request cap
const HG_MCP_FAIL_LIMIT = 20;           // failed auths per REMOTE_ADDR …
const HG_MCP_FAIL_GLOBAL_LIMIT = 200;   // … and across all sources …
const HG_MCP_FAIL_WINDOW_MIN = 15;      // … per this many minutes
const HG_MCP_AUDIT_THROTTLE_SEC = 60;   // min seconds between audit writes

/** A fresh bearer token. Shown once in Admin; only its hash is stored. */
function hg_mcp_generate_token(): string
{
    return HG_MCP_TOKEN_PREFIX . bin2hex(random_bytes(32));
}

function hg_mcp_token_hash(string $token): string
{
    return hash('sha256', $token);
}

/**
 * Constant-time token check. Fails closed: a missing/empty stored hash
 * (endpoint disabled, or token revoked) never authenticates, and a
 * missing/oversized presented token never reaches the comparison.
 */
function hg_mcp_token_verify(?string $presented, ?string $storedHash): bool
{
    if ($presented === null || $presented === '' || strlen($presented) > 512) {
        return false;
    }
    if ($storedHash === null || preg_match('/^[0-9a-f]{64}$/', $storedHash) !== 1) {
        return false;
    }
    return hash_equals($storedHash, hg_mcp_token_hash($presented));
}

/**
 * Failed-auth throttle key (pure). Keyed ONLY on REMOTE_ADDR — the TCP
 * peer the server actually saw. X-Forwarded-For / CF-Connecting-IP are
 * never consulted here: without a known trusted-proxy list they are
 * attacker-controlled, so keying on them lets one host rotate fake IPs
 * and never trip the limit (hg_ip_hash()/hg_client_ip() trust XFF for
 * analytics/login, which is exactly why the MCP throttle must not use
 * them). A missing/invalid REMOTE_ADDR collapses to one shared bucket
 * rather than no bucket. The global cap (HG_MCP_FAIL_GLOBAL_LIMIT)
 * bounds distributed guessing even if many real peers are used — and
 * bounds table growth, since throttled requests insert nothing.
 */
function hg_mcp_throttle_key(?string $remoteAddr, string $secret): string
{
    $ip = trim((string) $remoteAddr);
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
        $ip = '0.0.0.0';
    }
    return hash_hmac('sha256', 'mcp-throttle|' . $ip, $secret);
}

/**
 * Exact Content-Type check (pure): the media type must be exactly
 * application/json (case-insensitive), optionally followed by
 * well-formed `; name=value` parameters. A prefix match would also
 * accept application/jsonx or application/json-malicious; a bare
 * parameter, empty parameter, or trailing semicolon is rejected.
 */
function hg_mcp_is_json_content_type(?string $contentType): bool
{
    if ($contentType === null || trim($contentType) === '') {
        return false;
    }
    $parts = explode(';', $contentType);
    if (strtolower(trim((string) array_shift($parts))) !== 'application/json') {
        return false;
    }
    foreach ($parts as $param) {
        $param = trim($param);
        // RFC 9110 parameter: token "=" (token / quoted-string)
        if (preg_match('/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+=(?:[!#$%&\'*+\-.^_`|~0-9A-Za-z]+|"(?:[^"\\\\]|\\\\.)*")$/', $param) !== 1) {
            return false;
        }
    }
    return true;
}

/**
 * Browser-Origin guard (pure, DNS-rebinding). No Origin (real MCP
 * clients) is allowed. A present Origin must be exactly
 * https://<site host> — exact host (no www. alias, no trailing dot),
 * https only, no userinfo, no non-443 port, no path/query/fragment.
 * Anything unparseable, or an unparseable site URL, fails closed.
 */
function hg_mcp_origin_allowed(?string $origin, string $siteUrl): bool
{
    if ($origin === null || $origin === '') {
        return true;
    }
    $expectedHost = strtolower((string) parse_url($siteUrl, PHP_URL_HOST));
    if ($expectedHost === '') {
        return false;
    }
    $parts = parse_url($origin);
    if (!is_array($parts)) {
        return false;
    }
    return strtolower((string) ($parts['scheme'] ?? '')) === 'https'
        && strtolower((string) ($parts['host'] ?? '')) === $expectedHost
        && !isset($parts['user']) && !isset($parts['pass'])
        && (!isset($parts['port']) || $parts['port'] === 443)
        && ($parts['path'] ?? '') === ''
        && !isset($parts['query']) && !isset($parts['fragment']);
}

/**
 * Audit-stamp throttle (pure). The endpoint stamps mcp_last_used_at /
 * mcp_last_tool only for a validated tools/call — never for initialize,
 * ping, tools/list, or notifications — and even then skips the two DB
 * writes when the same tool was already stamped inside the throttle
 * window. A tool change always stamps, so "last tool" stays truthful;
 * a missing/garbage stamp always stamps (self-healing).
 */
function hg_mcp_audit_should_stamp(?string $lastUsedAt, ?string $lastTool, string $tool, int $now): bool
{
    if ($tool === '') {
        return false;
    }
    if ($lastUsedAt === null || $lastUsedAt === '') {
        return true;
    }
    $last = strtotime($lastUsedAt);
    if ($last === false) {
        return true;
    }
    if ($now - $last >= HG_MCP_AUDIT_THROTTLE_SEC) {
        return true;
    }
    return $lastTool !== $tool;
}

/** Extract the token from an Authorization header value, or null. */
function hg_mcp_bearer_token(?string $header): ?string
{
    if ($header === null) {
        return null;
    }
    if (preg_match('/^Bearer[ \t]+(\S+)$/i', trim($header), $m) !== 1) {
        return null;
    }
    return $m[1];
}

/* -------------------------------------------------------------------------
 * Argument validation (pure; throws InvalidArgumentException with a
 * caller-safe message that the endpoint returns as a tool error)
 * ---------------------------------------------------------------------- */

/** Integer argument with default + hard bounds. Rejects floats/strings. */
function hg_mcp_int_arg(array $args, string $key, int $default, int $min, int $max): int
{
    if (!array_key_exists($key, $args) || $args[$key] === null) {
        // A default outside the bounds is the "required" pattern
        // (e.g. id with default 0, min 1): missing means error, not 0.
        if ($default < $min || $default > $max) {
            throw new InvalidArgumentException("$key is required");
        }
        return $default;
    }
    $value = $args[$key];
    if (!is_int($value)) {
        throw new InvalidArgumentException("$key must be an integer");
    }
    if ($value < $min || $value > $max) {
        throw new InvalidArgumentException("$key must be between $min and $max");
    }
    return $value;
}

function hg_mcp_string_arg(array $args, string $key, int $maxLen, bool $required = true): string
{
    $value = $args[$key] ?? null;
    if ($value === null) {
        if ($required) {
            throw new InvalidArgumentException("$key is required");
        }
        return '';
    }
    if (!is_string($value)) {
        throw new InvalidArgumentException("$key must be a string");
    }
    $value = trim($value);
    if ($required && $value === '') {
        throw new InvalidArgumentException("$key must not be empty");
    }
    if (mb_strlen($value) > $maxLen) {
        throw new InvalidArgumentException("$key is too long (max $maxLen characters)");
    }
    return $value;
}

/** Escape a user string for a LIKE pattern (with ESCAPE '\\'). */
function hg_mcp_like_escape(string $value): string
{
    return strtr($value, ['\\' => '\\\\', '%' => '\\%', '_' => '\\_']);
}

/* -------------------------------------------------------------------------
 * Tool catalogue — the single source for tools/list. Names/descriptions
 * are owner-facing: this server controls Tony's own site data.
 * ---------------------------------------------------------------------- */

/** @return list<array<string, mixed>> */
function hg_mcp_tools(): array
{
    $days = [
        'type' => 'integer', 'minimum' => 1, 'maximum' => 90, 'default' => 30,
        'description' => 'Look-back window in days (UTC), 1–90.',
    ];
    $reportId = [
        'type' => 'integer', 'minimum' => 1,
        'description' => 'Report id from reports_list.',
    ];
    $obj = static fn(array $props, array $required = []): array => [
        'type' => 'object',
        'properties' => $props === [] ? new stdClass() : $props,
        'required' => $required,
        'additionalProperties' => false,
    ];
    $read = ['readOnlyHint' => true, 'destructiveHint' => false, 'openWorldHint' => false];
    $write = ['readOnlyHint' => false, 'destructiveHint' => false, 'openWorldHint' => false];

    return [
        [
            'name' => 'site_status',
            'description' => 'Hellagape health at a glance: site URL, schema version, tool catalogue size, open/resolved report counts, whether a report email is set, and when MCP was last used.',
            'inputSchema' => $obj([]),
            'annotations' => $read,
        ],
        [
            'name' => 'reports_list',
            'description' => 'List broken-tool reports from visitors, newest first. Fixing user-submitted errors is the top priority — check open reports first.',
            'inputSchema' => $obj([
                'status' => ['type' => 'string', 'enum' => ['open', 'resolved', 'all'], 'default' => 'open'],
                'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 100, 'default' => 20],
            ]),
            'annotations' => $read,
        ],
        [
            'name' => 'report_resolve',
            'description' => 'Mark a report resolved after its fix has shipped live.',
            'inputSchema' => $obj(['id' => $reportId], ['id']),
            'annotations' => $write,
        ],
        [
            'name' => 'report_reopen',
            'description' => 'Reopen a resolved report (the problem came back).',
            'inputSchema' => $obj(['id' => $reportId], ['id']),
            'annotations' => $write,
        ],
        [
            'name' => 'report_delete_resolved',
            'description' => 'Permanently delete a report. Only resolved reports can be deleted; open reports are refused.',
            'inputSchema' => $obj(['id' => $reportId], ['id']),
            'annotations' => ['readOnlyHint' => false, 'destructiveHint' => true, 'openWorldHint' => false],
        ],
        [
            'name' => 'analytics_summary',
            'description' => 'Traffic summary for the window: views, visitors, bots vs humans, tool runs, on-site searches (incl. zero-result), open reports, and top referrer groups.',
            'inputSchema' => $obj(['days' => $days]),
            'annotations' => $read,
        ],
        [
            'name' => 'top_tools',
            'description' => 'Most-viewed tools in the window with visitors, tool runs, and run rate.',
            'inputSchema' => $obj([
                'days' => $days,
                'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 100, 'default' => 20],
            ]),
            'annotations' => $read,
        ],
        [
            'name' => 'searches',
            'description' => 'On-site search demand: most-searched terms and zero-result terms (the strongest signal for what to build next).',
            'inputSchema' => $obj([
                'days' => $days,
                'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 100, 'default' => 20],
            ]),
            'annotations' => $read,
        ],
        [
            'name' => 'settings_get',
            'description' => 'Non-secret settings state: whether a report email is set (never the address itself), whether MCP is enabled, last MCP use, schema version, site URL.',
            'inputSchema' => $obj([]),
            'annotations' => $read,
        ],
        [
            'name' => 'report_email_set',
            'description' => 'Set the email that receives a copy of every broken-tool report. Pass an empty string to turn email copies off. Stored in the database, so it survives deploys.',
            'inputSchema' => $obj([
                'email' => ['type' => 'string', 'maxLength' => 191, 'description' => 'Email address, or empty string for off.'],
            ], ['email']),
            'annotations' => $write,
        ],
        [
            'name' => 'tools_search',
            'description' => 'Search the tool catalogue by name, slug, or category. Returns slug, name, category, and URL.',
            'inputSchema' => $obj([
                'query' => ['type' => 'string', 'maxLength' => 100],
                'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 50, 'default' => 20],
            ], ['query']),
            'annotations' => $read,
        ],
    ];
}

/** @return list<string> */
function hg_mcp_tool_names(): array
{
    return array_map(static fn(array $t): string => (string) $t['name'], hg_mcp_tools());
}
