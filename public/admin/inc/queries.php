<?php
/**
 * Read-side queries for the dashboard. All filters are bound, never interpolated.
 */

declare(strict_types=1);

function hg_range(): array
{
    $allowed = [7, 30, 90];
    $days = (int) ($_GET['range'] ?? 30);
    if (!in_array($days, $allowed, true)) {
        $days = 30;
    }
    $to = gmdate('Y-m-d');
    $from = gmdate('Y-m-d', strtotime($to . ' -' . ($days - 1) . ' days'));
    return [$from, $to, $days];
}

function hg_prev_range(string $from, string $to): array
{
    $days = (int) ((strtotime($to) - strtotime($from)) / 86400) + 1;
    $prevTo = gmdate('Y-m-d', strtotime($from . ' -1 day'));
    $prevFrom = gmdate('Y-m-d', strtotime($prevTo . ' -' . ($days - 1) . ' days'));
    return [$prevFrom, $prevTo];
}

function hg_views_summary(string $from, string $to): array
{
    $stmt = hg_db()->prepare(
        'SELECT COUNT(*) AS views, COUNT(DISTINCT visitor) AS visitors
           FROM hg_pageviews
          WHERE day BETWEEN ? AND ? AND is_bot = 0'
    );
    $stmt->execute([$from, $to]);
    $row = $stmt->fetch();
    return ['views' => (int) ($row['views'] ?? 0), 'visitors' => (int) ($row['visitors'] ?? 0)];
}

function hg_daily_series(string $from, string $to): array
{
    $stmt = hg_db()->prepare(
        'SELECT day, COUNT(*) AS views, COUNT(DISTINCT visitor) AS visitors
           FROM hg_pageviews
          WHERE day BETWEEN ? AND ? AND is_bot = 0
          GROUP BY day ORDER BY day'
    );
    $stmt->execute([$from, $to]);
    $rows = [];
    foreach ($stmt->fetchAll() as $row) {
        $rows[$row['day']] = ['views' => (int) $row['views'], 'visitors' => (int) $row['visitors']];
    }
    $out = [];
    for ($t = strtotime($from); $t <= strtotime($to); $t += 86400) {
        $day = gmdate('Y-m-d', $t);
        $out[] = ['day' => $day, 'views' => $rows[$day]['views'] ?? 0, 'visitors' => $rows[$day]['visitors'] ?? 0];
    }
    return $out;
}

function hg_top_paths(string $from, string $to, int $limit = 12): array
{
    $stmt = hg_db()->prepare(
        'SELECT path, COUNT(*) AS views, COUNT(DISTINCT visitor) AS visitors
           FROM hg_pageviews
          WHERE day BETWEEN ? AND ? AND is_bot = 0
          GROUP BY path ORDER BY views DESC LIMIT ' . $limit
    );
    $stmt->execute([$from, $to]);
    return $stmt->fetchAll();
}

function hg_top_refs(string $from, string $to, int $limit = 12): array
{
    $stmt = hg_db()->prepare(
        "SELECT COALESCE(ref_host, 'direct') AS ref_host, COUNT(*) AS views
           FROM hg_pageviews
          WHERE day BETWEEN ? AND ? AND is_bot = 0
          GROUP BY ref_host ORDER BY views DESC LIMIT " . $limit
    );
    $stmt->execute([$from, $to]);
    return $stmt->fetchAll();
}

function hg_engine_of(string $host): ?string
{
    $engines = [
        'gemini' => ['gemini.google.com', 'bard.google.com'], 'copilot' => ['copilot.microsoft.com'],
        'claude' => ['claude.ai'], 'you.com' => ['you.com'], 'phind' => ['phind.com'],
        'google' => ['google.', 'android-app'], 'bing' => ['bing.com', 'msn.com'], 'duckduckgo' => ['duckduckgo.com'],
        'yahoo' => ['search.yahoo'], 'yandex' => ['yandex.'], 'baidu' => ['baidu.com'],
        'brave' => ['search.brave.com'], 'ecosia' => ['ecosia.org'], 'startpage' => ['startpage.com'],
        'chatgpt' => ['chatgpt.com', 'chat.openai.com'], 'perplexity' => ['perplexity.ai'],
        'facebook' => ['facebook.com', 'fb.com'], 'reddit' => ['reddit.com'], 'x' => ['t.co', 'twitter.com', 'x.com'],
        'linkedin' => ['linkedin.com'], 'youtube' => ['youtube.com'], 'pinterest' => ['pinterest.'],
        'instagram' => ['instagram.com'], 'tiktok' => ['tiktok.com'], 'threads' => ['threads.net'], 'discord' => ['discord.com'], 'newsletter' => ['substack.com', 'mailchimp.com'],
    ];
    foreach ($engines as $name => $needles) {
        foreach ($needles as $needle) {
            if (str_contains($host, $needle)) {
                return $name;
            }
        }
    }
    return null;
}

function hg_referrer_groups(string $from, string $to, int $limit = 10): array
{
    $rows = hg_top_refs($from, $to, 200);
    $groups = [];
    foreach ($rows as $row) {
        $host = $row['ref_host'];
        $label = $host === 'direct' ? 'direct' : ($host === 'internal' ? 'internal navigation' : (hg_engine_of($host) ?? 'other sites'));
        $groups[$label] = ($groups[$label] ?? 0) + (int) $row['views'];
    }
    arsort($groups);
    return array_slice($groups, 0, $limit, true);
}

function hg_breakdown(string $column, string $from, string $to, int $limit = 10): array
{
    $allowed = ['device', 'browser', 'os', 'country'];
    if (!in_array($column, $allowed, true)) {
        throw new InvalidArgumentException('column not allowed');
    }
    $stmt = hg_db()->prepare(
        "SELECT $column AS label, COUNT(*) AS views
           FROM hg_pageviews
          WHERE day BETWEEN ? AND ? AND is_bot = 0
          GROUP BY $column ORDER BY views DESC LIMIT " . $limit
    );
    $stmt->execute([$from, $to]);
    return $stmt->fetchAll();
}

function hg_site_searches(string $from, string $to, int $limit = 15): array
{
    $stmt = hg_db()->prepare(
        'SELECT term, COUNT(*) AS n, MAX(results) AS results
           FROM hg_searches
          WHERE day BETWEEN ? AND ?
          GROUP BY term ORDER BY n DESC LIMIT ' . $limit
    );
    $stmt->execute([$from, $to]);
    return $stmt->fetchAll();
}

function hg_incoming_queries(string $from, string $to, int $limit = 15): array
{
    $stmt = hg_db()->prepare(
        "SELECT query, COUNT(*) AS n
           FROM hg_pageviews
          WHERE day BETWEEN ? AND ? AND is_bot = 0 AND query IS NOT NULL AND query <> ''
          GROUP BY query ORDER BY n DESC LIMIT " . $limit
    );
    $stmt->execute([$from, $to]);
    return $stmt->fetchAll();
}

function hg_tool_rows(string $from, string $to, string $order = 'views', int $limit = 200): array
{
    $orderSql = match ($order) {
        'name' => 't.name',
        'runs' => 'runs DESC, views DESC',
        'rate' => 'run_rate DESC, runs DESC',
        default => 'views DESC',
    };
    $stmt = hg_db()->prepare(
        "SELECT t.slug, t.name, t.category_name,
                COALESCE(v.views, 0) AS views,
                COALESCE(v.visitors, 0) AS visitors,
                COALESCE(r.runs, 0) AS runs,
                COALESCE(r.run_visitors, 0) AS run_visitors,
                CASE WHEN COALESCE(v.views, 0) > 0
                     THEN COALESCE(r.runs, 0) / v.views ELSE 0 END AS run_rate
           FROM hg_tools t
           LEFT JOIN (
                SELECT path, COUNT(*) AS views, COUNT(DISTINCT visitor) AS visitors
                  FROM hg_pageviews
                 WHERE day BETWEEN ? AND ? AND is_bot = 0
                 GROUP BY path
           ) v ON v.path = CONCAT('/', t.slug, '/')
           LEFT JOIN (
                SELECT path, COUNT(*) AS runs, COUNT(DISTINCT visitor) AS run_visitors
                  FROM hg_events
                 WHERE name = 'tool_run' AND day BETWEEN ? AND ?
                 GROUP BY path
           ) r ON r.path = CONCAT('/', t.slug, '/')
          ORDER BY $orderSql LIMIT " . $limit
    );
    $stmt->execute([$from, $to, $from, $to]);
    return $stmt->fetchAll();
}

/** Catalogue size and how many tools got a non-bot view in the range. */
function hg_tool_coverage(string $from, string $to): array
{
    $stmt = hg_db()->prepare(
        'SELECT (SELECT COUNT(*) FROM hg_tools) AS catalogue,
                (SELECT COUNT(DISTINCT t.slug)
                   FROM hg_tools t
                   JOIN hg_pageviews p ON p.path = CONCAT(\'/\', t.slug, \'/\')
                    AND p.day BETWEEN ? AND ? AND p.is_bot = 0) AS with_traffic'
    );
    $stmt->execute([$from, $to]);
    $row = $stmt->fetch() ?: [];
    return [
        'catalogue' => (int) ($row['catalogue'] ?? 0),
        'with_traffic' => (int) ($row['with_traffic'] ?? 0),
    ];
}

/** Total tool runs and distinct pages that produced at least one. */
function hg_tool_run_summary(string $from, string $to): array
{
    $stmt = hg_db()->prepare(
        "SELECT COUNT(*) AS runs, COUNT(DISTINCT path) AS pages, COUNT(DISTINCT visitor) AS visitors
           FROM hg_events
          WHERE name = 'tool_run' AND day BETWEEN ? AND ?"
    );
    $stmt->execute([$from, $to]);
    $row = $stmt->fetch();
    return [
        'runs' => (int) ($row['runs'] ?? 0),
        'pages' => (int) ($row['pages'] ?? 0),
        'visitors' => (int) ($row['visitors'] ?? 0),
    ];
}

/** One tool's headline numbers for the drilldown page. */
function hg_tool_detail(string $path, string $from, string $to): array
{
    $pdo = hg_db();
    $views = $pdo->prepare(
        'SELECT COUNT(*) AS views, COUNT(DISTINCT visitor) AS visitors
           FROM hg_pageviews WHERE path = ? AND day BETWEEN ? AND ? AND is_bot = 0'
    );
    $views->execute([$path, $from, $to]);
    $row = $views->fetch() ?: ['views' => 0, 'visitors' => 0];

    $runs = $pdo->prepare(
        "SELECT COUNT(*) AS runs, COUNT(DISTINCT visitor) AS run_visitors
           FROM hg_events WHERE name = 'tool_run' AND path = ? AND day BETWEEN ? AND ?"
    );
    $runs->execute([$path, $from, $to]);
    $runRow = $runs->fetch() ?: ['runs' => 0, 'run_visitors' => 0];

    $v = (int) $row['views'];
    $r = (int) $runRow['runs'];
    return [
        'views' => $v,
        'visitors' => (int) $row['visitors'],
        'runs' => $r,
        'run_visitors' => (int) $runRow['run_visitors'],
        'rate' => $v > 0 ? $r / $v : 0.0,
    ];
}

/** Daily views and runs for one path, zero-filled across the range. */
function hg_tool_daily(string $path, string $from, string $to): array
{
    $views = hg_db()->prepare(
        'SELECT day, COUNT(*) AS views FROM hg_pageviews
          WHERE path = ? AND day BETWEEN ? AND ? AND is_bot = 0
          GROUP BY day'
    );
    $views->execute([$path, $from, $to]);
    $byDay = [];
    foreach ($views->fetchAll() as $row) {
        $byDay[(string) $row['day']]['views'] = (int) $row['views'];
    }

    $runs = hg_db()->prepare(
        "SELECT day, COUNT(*) AS runs FROM hg_events
          WHERE name = 'tool_run' AND path = ? AND day BETWEEN ? AND ?
          GROUP BY day"
    );
    $runs->execute([$path, $from, $to]);
    foreach ($runs->fetchAll() as $row) {
        $byDay[(string) $row['day']]['runs'] = (int) $row['runs'];
    }

    $out = [];
    for ($t = strtotime($from); $t <= strtotime($to); $t += 86400) {
        $day = gmdate('Y-m-d', $t);
        $out[] = [
            'day' => $day,
            'views' => $byDay[$day]['views'] ?? 0,
            'runs' => $byDay[$day]['runs'] ?? 0,
        ];
    }
    return $out;
}

/** A per-path breakdown for one tool: referrers, devices or countries. */
function hg_tool_breakdown(string $column, string $path, string $from, string $to, int $limit = 10): array
{
    $allowed = ['ref_host' => 'COALESCE(ref_host, \'direct\')', 'device' => 'device', 'country' => 'country'];
    if (!isset($allowed[$column])) {
        throw new InvalidArgumentException('column not allowed');
    }
    $expr = $allowed[$column];
    $stmt = hg_db()->prepare(
        "SELECT $expr AS label, COUNT(*) AS views
           FROM hg_pageviews
          WHERE path = ? AND day BETWEEN ? AND ? AND is_bot = 0
          GROUP BY $expr ORDER BY views DESC LIMIT " . $limit
    );
    $stmt->execute([$path, $from, $to]);
    return $stmt->fetchAll();
}

/** On-site searches whose term looks like this tool's name or slug. */
function hg_tool_searches(string $name, string $slug, string $from, string $to, int $limit = 12): array
{
    $nameTerm = '%' . mb_strtolower($name) . '%';
    $slugTerm = '%' . str_replace('-', ' ', mb_strtolower($slug)) . '%';
    $stmt = hg_db()->prepare(
        'SELECT term, COUNT(*) AS n, MAX(results) AS results
           FROM hg_searches
          WHERE day BETWEEN ? AND ? AND (LOWER(term) LIKE ? OR LOWER(term) LIKE ?)
          GROUP BY term ORDER BY n DESC LIMIT ' . $limit
    );
    $stmt->execute([$from, $to, $nameTerm, $slugTerm]);
    return $stmt->fetchAll();
}

/**
 * Search demand: terms that returned nothing, or almost nothing. These are
 * the strongest signal for what to build next.
 */
function hg_demand_rows(string $from, string $to, int $maxResults = 0, int $limit = 40): array
{
    $stmt = hg_db()->prepare(
        'SELECT term, COUNT(*) AS n, MAX(results) AS results, MAX(day) AS last_seen
           FROM hg_searches
          WHERE day BETWEEN ? AND ? AND results IS NOT NULL AND results <= ?
          GROUP BY term ORDER BY n DESC, term ASC LIMIT ' . $limit
    );
    $stmt->execute([$from, $to, $maxResults]);
    return $stmt->fetchAll();
}

/** Demand totals for the page header. */
function hg_demand_summary(string $from, string $to): array
{
    $stmt = hg_db()->prepare(
        'SELECT COUNT(*) AS searches,
                SUM(results IS NOT NULL) AS known,
                SUM(results = 0) AS zero,
                SUM(results > 0 AND results <= 2) AS low,
                COUNT(DISTINCT term) AS terms
           FROM hg_searches WHERE day BETWEEN ? AND ?'
    );
    $stmt->execute([$from, $to]);
    $row = $stmt->fetch() ?: [];
    return [
        'searches' => (int) ($row['searches'] ?? 0),
        'known' => (int) ($row['known'] ?? 0),
        'zero' => (int) ($row['zero'] ?? 0),
        'low' => (int) ($row['low'] ?? 0),
        'terms' => (int) ($row['terms'] ?? 0),
    ];
}

function hg_zero_traffic_tools(string $from, string $to, int $limit = 50): array
{
    $stmt = hg_db()->prepare(
        "SELECT t.slug, t.name, t.category_name
           FROM hg_tools t
           LEFT JOIN hg_pageviews p
             ON p.path = CONCAT('/', t.slug, '/') AND p.day BETWEEN ? AND ? AND p.is_bot = 0
          WHERE p.id IS NULL
          ORDER BY t.category_name, t.name LIMIT " . $limit
    );
    $stmt->execute([$from, $to]);
    return $stmt->fetchAll();
}

function hg_category_rows(string $from, string $to): array
{
    $stmt = hg_db()->prepare(
        "SELECT t.category_name,
                COUNT(DISTINCT t.slug) AS tools,
                COALESCE(SUM(v.views), 0) AS views
           FROM hg_tools t
           LEFT JOIN (
                SELECT path, COUNT(*) AS views
                  FROM hg_pageviews
                 WHERE day BETWEEN ? AND ? AND is_bot = 0
                 GROUP BY path
           ) v ON v.path = CONCAT('/', t.slug, '/')
          GROUP BY t.category_name ORDER BY views DESC"
    );
    $stmt->execute([$from, $to]);
    return $stmt->fetchAll();
}

function hg_events(string $from, string $to, int $limit = 20): array
{
    $stmt = hg_db()->prepare(
        'SELECT name, COUNT(*) AS n, COALESCE(SUM(value), 0) AS total
           FROM hg_events
          WHERE day BETWEEN ? AND ?
          GROUP BY name ORDER BY n DESC LIMIT ' . $limit
    );
    $stmt->execute([$from, $to]);
    return $stmt->fetchAll();
}

function hg_revenue_summary(string $from, string $to): int
{
    $stmt = hg_db()->prepare('SELECT COALESCE(SUM(cents), 0) AS cents FROM hg_revenue WHERE day BETWEEN ? AND ?');
    $stmt->execute([$from, $to]);
    return (int) $stmt->fetchColumn();
}

function hg_revenue_days(string $from, string $to): array
{
    $stmt = hg_db()->prepare('SELECT day, cents, note FROM hg_revenue WHERE day BETWEEN ? AND ? ORDER BY day DESC');
    $stmt->execute([$from, $to]);
    return $stmt->fetchAll();
}

function hg_uptime_summary(int $days = 7): array
{
    $since = gmdate('Y-m-d H:i:s', time() - $days * 86400);
    $stmt = hg_db()->prepare(
        'SELECT target, COUNT(*) AS checks, SUM(ok) AS ok_checks, AVG(ms) AS avg_ms, MAX(ms) AS max_ms
           FROM hg_uptime WHERE ts >= ? GROUP BY target ORDER BY target'
    );
    $stmt->execute([$since]);
    $rows = $stmt->fetchAll();

    // One ordered pass for every target instead of a query per target.
    $durations = hg_db()->prepare('SELECT target, ms FROM hg_uptime WHERE ts >= ? ORDER BY target, ms ASC');
    $durations->execute([$since]);
    $byTarget = [];
    foreach ($durations->fetchAll() as $probe) {
        $byTarget[(string) $probe['target']][] = (int) $probe['ms'];
    }
    foreach ($rows as &$row) {
        $all = $byTarget[(string) $row['target']] ?? [];
        $row['p95_ms'] = $all ? $all[max(0, (int) ceil(count($all) * 0.95) - 1)] : 0;
    }
    unset($row);
    return $rows;
}

function hg_uptime_recent(int $limit = 40): array
{
    $stmt = hg_db()->prepare('SELECT ts, target, status, ms, ok FROM hg_uptime ORDER BY ts DESC LIMIT ' . $limit);
    $stmt->execute();
    return $stmt->fetchAll();
}

function hg_bot_share(string $from, string $to): array
{
    $stmt = hg_db()->prepare(
        'SELECT SUM(is_bot = 1) AS bots, SUM(is_bot = 0) AS humans FROM hg_pageviews WHERE day BETWEEN ? AND ?'
    );
    $stmt->execute([$from, $to]);
    $row = $stmt->fetch();
    return ['bots' => (int) ($row['bots'] ?? 0), 'humans' => (int) ($row['humans'] ?? 0)];
}

/** Import the tool catalogue from the exported search index. */
function hg_sync_tools(): int
{
    $file = HG_ADMIN_ROOT . '/../search-index.json';
    if (!is_file($file)) {
        return 0;
    }
    $data = json_decode((string) file_get_contents($file), true);
    if (!is_array($data)) {
        return 0;
    }
    $pdo = hg_db();
    $stmt = $pdo->prepare(
        'INSERT INTO hg_tools (slug, name, category, category_name, updated_at)
         VALUES (?, ?, ?, ?, UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE name = VALUES(name), category = VALUES(category),
                                 category_name = VALUES(category_name), updated_at = VALUES(updated_at)'
    );
    $count = 0;
    foreach ($data as $row) {
        if (!isset($row['slug'], $row['name'], $row['category'], $row['categoryName'])) {
            continue;
        }
        $stmt->execute([
            substr((string) $row['slug'], 0, 191),
            substr((string) $row['name'], 0, 191),
            substr((string) $row['category'], 0, 64),
            substr((string) $row['categoryName'], 0, 191),
        ]);
        $count++;
    }
    hg_set_setting('tools_synced_at', gmdate('c'));
    return $count;
}
