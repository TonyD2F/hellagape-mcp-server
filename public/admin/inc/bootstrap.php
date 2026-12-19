<?php
/**
 * Bootstrap for the Hellagape admin app: config, PDO, session, helpers.
 *
 * This file is loaded by every admin page and by the public collector. It must
 * stay dependency-free (no Composer) so it runs on shared hosting as-is.
 */

declare(strict_types=1);

const HG_ADMIN_ROOT = __DIR__ . '/..';

function hg_config(): array
{
    static $config = null;
    if ($config !== null) {
        return $config;
    }
    $path = HG_ADMIN_ROOT . '/config.php';
    if (!is_file($path)) {
        throw new RuntimeException('admin/config.php is missing. Copy config.sample.php and fill it in.');
    }
    /** @var array $loaded */
    $loaded = require $path;
    foreach (['db', 'site_url', 'app_secret', 'cron_key'] as $key) {
        if (!isset($loaded[$key])) {
            throw new RuntimeException("admin/config.php is missing '$key'.");
        }
    }
    $loaded['retention'] = $loaded['retention'] ?? ['pageviews' => 90, 'events' => 180, 'uptime' => 90];
    $loaded['exclude_paths'] = $loaded['exclude_paths'] ?? ['/admin', '/api/collect.php'];
    $config = $loaded;
    return $config;
}

function hg_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }
    $db = hg_config()['db'];
    $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s', $db['host'], $db['port'], $db['name'], $db['charset']);
    $pdo = new PDO($dsn, $db['user'], $db['pass'], [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
    return $pdo;
}

/**
 * Schema migrations.
 *
 * `hg_migrate()` runs on every request, so the common case (schema already up
 * to date) costs one query. The version lives in `hg_settings` under
 * `schema_version`. An install created before versioning reads as 0 and
 * re-runs the baseline, which is all `CREATE TABLE IF NOT EXISTS` and
 * therefore a no-op there.
 *
 * To add a feature: bump HG_SCHEMA_VERSION and append a matching entry to
 * hg_migrations(). Never edit an entry that has shipped — live installs have
 * already run it.
 */
const HG_SCHEMA_VERSION = 3;

function hg_migrate(): void
{
    $pdo = hg_db();
    $hasSettings = (bool) $pdo->query("SHOW TABLES LIKE 'hg_settings'")->fetchColumn();
    $version = 0;

    if ($hasSettings) {
        $version = (int) ($pdo->query("SELECT v FROM hg_settings WHERE k = 'schema_version'")->fetchColumn() ?: 0);
        if ($version >= HG_SCHEMA_VERSION) {
            return;
        }
    }

    foreach (hg_migrations() as $target => $steps) {
        if ($target <= $version) {
            continue;
        }
        foreach ($steps as $step) {
            $step($pdo);
        }
        hg_set_setting('schema_version', (string) $target);
        $version = $target;
    }
}

/**
 * Ordered migrations, keyed by the schema version they produce.
 * Every statement is idempotent so a half-applied install can be re-run.
 *
 * @return array<int, list<callable(PDO): void>>
 */
function hg_migrations(): array
{
    return [
        1 => [
            static function (PDO $pdo): void {
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_settings (
  k VARCHAR(64) NOT NULL PRIMARY KEY,
  v TEXT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_pageviews (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ts DATETIME NOT NULL,
  day DATE NOT NULL,
  path VARCHAR(191) NOT NULL,
  ref_host VARCHAR(191) NULL,
  ref_url VARCHAR(500) NULL,
  utm_source VARCHAR(100) NULL,
  utm_medium VARCHAR(100) NULL,
  utm_campaign VARCHAR(100) NULL,
  query VARCHAR(191) NULL,
  device VARCHAR(16) NOT NULL DEFAULT 'unknown',
  browser VARCHAR(32) NOT NULL DEFAULT 'unknown',
  os VARCHAR(32) NOT NULL DEFAULT 'unknown',
  country CHAR(2) NOT NULL DEFAULT 'XX',
  visitor CHAR(32) NOT NULL,
  is_bot TINYINT(1) NOT NULL DEFAULT 0,
  KEY hg_day (day),
  KEY hg_path_day (path, day),
  KEY hg_visitor_ts (visitor, ts),
  KEY hg_ref_day (ref_host, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ts DATETIME NOT NULL,
  day DATE NOT NULL,
  name VARCHAR(32) NOT NULL,
  path VARCHAR(191) NOT NULL,
  visitor CHAR(32) NOT NULL,
  meta VARCHAR(255) NULL,
  value DECIMAL(12,2) NULL,
  KEY hg_day (day),
  KEY hg_name_day (name, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_searches (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ts DATETIME NOT NULL,
  day DATE NOT NULL,
  term VARCHAR(191) NOT NULL,
  results INT NULL,
  visitor CHAR(32) NOT NULL,
  KEY hg_day (day),
  KEY hg_term_day (term, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_tools (
  slug VARCHAR(191) NOT NULL PRIMARY KEY,
  name VARCHAR(191) NOT NULL,
  category VARCHAR(64) NOT NULL,
  category_name VARCHAR(191) NOT NULL,
  updated_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_revenue (
  day DATE NOT NULL PRIMARY KEY,
  cents INT NOT NULL DEFAULT 0,
  note VARCHAR(255) NULL,
  updated_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_uptime (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ts DATETIME NOT NULL,
  target VARCHAR(191) NOT NULL,
  status SMALLINT NOT NULL,
  ms INT NOT NULL,
  ok TINYINT(1) NOT NULL,
  KEY hg_target_ts (target, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_admins (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  pass_hash VARCHAR(255) NOT NULL,
  created_at DATETIME NOT NULL,
  last_login DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_login_attempts (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ip_hash CHAR(64) NOT NULL,
  ts DATETIME NOT NULL,
  KEY hg_ip_ts (ip_hash, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_reports (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ts DATETIME NOT NULL,
  day DATE NOT NULL,
  path VARCHAR(191) NOT NULL,
  category VARCHAR(32) NOT NULL DEFAULT 'other',
  message TEXT NOT NULL,
  email VARCHAR(191) NULL,
  visitor CHAR(32) NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'open',
  KEY hg_day (day),
  KEY hg_status_day (status, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
                if (hg_setting('installed_at') === null) {
                    hg_set_setting('installed_at', gmdate('c'));
                }
            },
        ],
        2 => [
            // Tool-run reporting groups hg_events by path for one event name;
            // the (name, day) index cannot serve that grouping.
            static function (PDO $pdo): void {
                hg_add_index($pdo, 'hg_events', 'hg_name_path_day', 'name, path, day');
            },
            // Zero-result search reports filter on results and day together.
            static function (PDO $pdo): void {
                hg_add_index($pdo, 'hg_searches', 'hg_results_day', 'results, day');
            },
            // Reports are read per tool page, newest first.
            static function (PDO $pdo): void {
                hg_add_index($pdo, 'hg_reports', 'hg_path_status_ts', 'path, status, ts');
            },
        ],
        3 => [
            // MCP endpoint (public/api/mcp.php) failed-auth throttle.
            // Separate from hg_login_attempts so MCP probing cannot lock
            // the admin login (or vice versa). IP hashes only, no raw IPs.
            static function (PDO $pdo): void {
                $pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS hg_mcp_attempts (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ip_hash CHAR(64) NOT NULL,
  ts DATETIME NOT NULL,
  KEY hg_ip_ts (ip_hash, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
SQL);
            },
        ],
    ];
}

/**
 * Add an index unless it is already there. MySQL has no CREATE INDEX IF NOT
 * EXISTS, so ask information_schema first.
 */
function hg_add_index(PDO $pdo, string $table, string $index, string $columns): void
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM information_schema.statistics
          WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?'
    );
    $stmt->execute([$table, $index]);
    if ((int) $stmt->fetchColumn() > 0) {
        return;
    }
    $pdo->exec(sprintf('CREATE INDEX `%s` ON `%s` (%s)', $index, $table, $columns));
}

/**
 * Request-scoped settings cache. Shared by the getter and the setter so a
 * value written during a request (a migration, a sync) is read back correctly
 * instead of returning the stale pre-write value.
 */
function &hg_setting_cache(): array
{
    static $cache = [];
    return $cache;
}

function hg_setting(string $key, ?string $default = null): ?string
{
    $cache = &hg_setting_cache();
    if (array_key_exists($key, $cache)) {
        return $cache[$key];
    }
    $stmt = hg_db()->prepare('SELECT v FROM hg_settings WHERE k = ?');
    $stmt->execute([$key]);
    $value = $stmt->fetchColumn();
    $cache[$key] = $value === false ? $default : (string) $value;
    return $cache[$key];
}

function hg_set_setting(string $key, string $value): void
{
    $stmt = hg_db()->prepare('INSERT INTO hg_settings (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)');
    $stmt->execute([$key, $value]);
    $cache = &hg_setting_cache();
    $cache[$key] = $value;
}

/**
 * Where broken-tool report emails go.
 *
 * The Admin → Settings value lives in hg_settings (the database), NOT in
 * admin/config.php: archive deploys replace the whole site tree and delete
 * the server-only config.php, which silently cleared report_email on every
 * deploy. The database survives deploys, so the setting does too.
 * config.php 'report_email' is kept only as a legacy fallback for installs
 * that set it there and never opened Settings. A saved empty value in
 * Settings means "off" and wins over the config fallback.
 */
function hg_report_email(): string
{
    try {
        $saved = hg_setting('report_email');
    } catch (Throwable) {
        $saved = null; // settings table not migrated yet — fall through
    }
    $candidate = $saved !== null
        ? trim($saved)
        : trim((string) (hg_config()['report_email'] ?? ''));
    return filter_var($candidate, FILTER_VALIDATE_EMAIL) !== false ? $candidate : '';
}

/* -------------------------------------------------------------------------
 * Session, auth, CSRF
 * ---------------------------------------------------------------------- */

function hg_is_https(): bool
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
}

function hg_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    session_name('hg_admin');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/admin',
        'secure'   => hg_is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function hg_admin(): ?array
{
    hg_session();
    $id = $_SESSION['admin_id'] ?? null;
    if (!$id) {
        return null;
    }
    static $admin = null;
    if ($admin !== null) {
        return $admin;
    }
    $stmt = hg_db()->prepare('SELECT id, username, last_login FROM hg_admins WHERE id = ?');
    $stmt->execute([(int) $id]);
    $row = $stmt->fetch();
    if (!$row) {
        unset($_SESSION['admin_id']);
        return null;
    }
    $admin = $row;
    return $admin;
}

function hg_require_admin(): array
{
    $admin = hg_admin();
    if ($admin === null) {
        header('Location: /admin/login.php');
        exit;
    }
    return $admin;
}

function hg_csrf_token(): string
{
    hg_session();
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(24));
    }
    return $_SESSION['csrf'];
}

function hg_csrf_check(): void
{
    hg_session();
    $sent = $_POST['csrf'] ?? '';
    if (!is_string($sent) || !hash_equals($_SESSION['csrf'] ?? '', $sent)) {
        http_response_code(419);
        exit('Session expired. Reload the page and try again.');
    }
}

/* -------------------------------------------------------------------------
 * Small helpers
 * ---------------------------------------------------------------------- */

function e(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function hg_client_ip(): string
{
    // Hostinger terminates TLS upstream; trust only the platform header.
    $forwarded = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
    if ($forwarded !== '') {
        $first = trim(explode(',', $forwarded)[0]);
        if (filter_var($first, FILTER_VALIDATE_IP)) {
            return $first;
        }
    }
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

function hg_ip_hash(): string
{
    return hash_hmac('sha256', hg_client_ip(), hg_config()['app_secret']);
}

/**
 * Cookieless visitor identity: HMAC of IP + user agent with a secret that
 * rotates daily. The same person cannot be linked across days.
 */
function hg_visitor_hash(string $day): string
{
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    return substr(hash_hmac('sha256', hg_client_ip() . '|' . $ua . '|' . $day, hg_config()['app_secret']), 0, 32);
}

function hg_is_bot(string $ua): bool
{
    return (bool) preg_match('/bot|crawl|spider|slurp|preview|prefetch|headless|monitor|curl|wget|python|axios|go-http|node-fetch|undici|okhttp|java\/|httpclient|scrapy|lighthouse|pagespeed|gtmetrix|phantomjs|selenium|puppeteer|playwright|feedfetcher|validator/i', $ua);
}

function hg_device(string $ua): string
{
    if (preg_match('/iPad|Tablet|PlayBook|Silk/i', $ua)) {
        return 'tablet';
    }
    if (preg_match('/Mobile|Android|iPhone|iPod|Windows Phone/i', $ua)) {
        return 'mobile';
    }
    if ($ua === '') {
        return 'unknown';
    }
    return 'desktop';
}

function hg_browser(string $ua): string
{
    return match (true) {
        str_contains($ua, 'Edg/')                          => 'Edge',
        str_contains($ua, 'OPR/'), str_contains($ua, 'Opera') => 'Opera',
        str_contains($ua, 'Firefox/')                      => 'Firefox',
        str_contains($ua, 'Chrome/'), str_contains($ua, 'CriOS') => 'Chrome',
        str_contains($ua, 'Safari/')                       => 'Safari',
        $ua === ''                                         => 'unknown',
        default                                            => 'Other',
    };
}

function hg_os(string $ua): string
{
    return match (true) {
        str_contains($ua, 'Android')            => 'Android',
        str_contains($ua, 'iPhone'), str_contains($ua, 'iPad'), str_contains($ua, 'iPod') => 'iOS',
        str_contains($ua, 'Windows')            => 'Windows',
        str_contains($ua, 'Mac OS X')           => 'macOS',
        str_contains($ua, 'CrOS')               => 'ChromeOS',
        str_contains($ua, 'Linux')              => 'Linux',
        $ua === ''                              => 'unknown',
        default                                 => 'Other',
    };
}

function hg_country(): string
{
    foreach (['HTTP_CF_IPCOUNTRY', 'HTTP_X_COUNTRY_CODE', 'HTTP_GEOIP_COUNTRY_CODE'] as $header) {
        $code = strtoupper(substr((string) ($_SERVER[$header] ?? ''), 0, 2));
        if (preg_match('/^[A-Z]{2}$/', $code) && $code !== 'XX') {
            return $code;
        }
    }
    return 'XX';
}

function hg_referrer(): array
{
    $raw = (string) ($_SERVER['HTTP_REFERER'] ?? '');
    if ($raw === '') {
        return [null, null];
    }
    $parts = parse_url($raw);
    if (!is_array($parts) || empty($parts['host'])) {
        return [null, null];
    }
    $host = strtolower(preg_replace('/^www\./', '', $parts['host']));
    return [$host, substr($raw, 0, 500)];
}

function hg_clean_path(string $raw): string
{
    $path = parse_url($raw, PHP_URL_PATH);
    if (!is_string($path) || $path === '' || $path[0] !== '/') {
        return '/';
    }
    $path = substr($path, 0, 191);
    // The site is exported with trailing slashes; normalise so /merge-pdf and
    // /merge-pdf/ are the same row. Static files (with an extension) are left
    // alone — they are not pageviews.
    if ($path !== '/' && !str_ends_with($path, '/')) {
        $last = substr($path, (int) strrpos($path, '/') + 1);
        if (!str_contains($last, '.')) {
            $path .= '/';
        }
    }
    return $path;
}

function hg_fmt_int(int|float|string $n): string
{
    return number_format((float) $n, 0, '.', ',');
}

function hg_fmt_pct(float $part, float $whole): string
{
    if ($whole <= 0) {
        return '0.0%';
    }
    return number_format(($part / $whole) * 100, 1) . '%';
}

function hg_fmt_money(int $cents): string
{
    return '$' . number_format($cents / 100, 2);
}

function hg_ago(string $ts): string
{
    $diff = time() - strtotime($ts . ' UTC');
    if ($diff < 60) {
        return 'just now';
    }
    if ($diff < 3600) {
        return floor($diff / 60) . 'm ago';
    }
    if ($diff < 86400) {
        return floor($diff / 3600) . 'h ago';
    }
    return floor($diff / 86400) . 'd ago';
}
