<?php
/**
 * Shared admin chrome. Pages call hg_layout_start() / hg_layout_end().
 */

declare(strict_types=1);

function hg_nav_items(): array
{
    return [
        'overview' => ['label' => 'Overview', 'icon' => 'M4 13h6V4H4v9Zm0 7h6v-5H4v5Zm10 0h6V11h-6v9Zm0-16v5h6V4h-6Z'],
        'traffic'  => ['label' => 'Traffic',  'icon' => 'M4 19h16v2H4v-2Zm2-8h3v6H6v-6Zm5-6h3v12h-3V5Zm5 3h3v9h-3V8Z'],
        'tools'    => ['label' => 'Tools',    'icon' => 'M21 6h-7V4h7v2Zm0 4h-7v2h7v-2Zm0 6h-7v2h7v-2ZM3 6h9v2H3V6Zm0 6h9v2H3v-2Zm0 6h9v2H3v-2Z'],
        'demand'   => ['label' => 'Demand',   'icon' => 'M15.5 14h-.8l-.3-.3a6.5 6.5 0 1 0-.7.7l.3.3v.8l5 5 1.5-1.5-5-5ZM9.5 14a4.5 4.5 0 1 1 0-9 4.5 4.5 0 0 1 0 9Z'],
        'revenue'  => ['label' => 'Revenue',  'icon' => 'M12 2 3 7v10l9 5 9-5V7l-9-5Zm1 14h-2v-1.2a3 3 0 0 1-2.3-2.3h2a1.2 1.2 0 0 0 1.3 1c.7 0 1-.3 1-.8 0-.6-.4-.8-1.5-1.1-1.4-.4-2.7-1-2.7-2.6 0-1.2.9-2.1 2.2-2.4V5h2v1.6c1.2.3 2 1.1 2.2 2.2h-2a1 1 0 0 0-1.1-.9c-.6 0-1 .3-1 .7 0 .5.4.7 1.5 1 1.4.4 2.7 1 2.7 2.7 0 1.3-.9 2.2-2.3 2.5V16Z'],
        'uptime'   => ['label' => 'Uptime',   'icon' => 'M3 12h4l2.5-7 4 14L16 12h5v2h-3.6l-2.9 6-4-14L9.4 14H3v-2Z'],
        'reports'  => ['label' => 'Reports',  'icon' => 'M20 2H4a2 2 0 0 0-2 2v18l4-4h14a2 2 0 0 0 2-2V4a2 2 0 0 0-2-2Zm-9 9H7V9h4v2Zm6 0h-4V9h4v2Zm-6 4H7v-2h4v2Zm6 0h-4v-2h4v2Z'],
        'settings' => ['label' => 'Settings', 'icon' => 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8Zm9.4 4c0 .5 0 1-.1 1.5l2 1.6-2 3.4-2.4-1a7.6 7.6 0 0 1-2.6 1.5l-.4 2.5h-4l-.4-2.5a7.6 7.6 0 0 1-2.6-1.5l-2.4 1-2-3.4 2-1.6a8 8 0 0 1 0-3L.5 9.9l2-3.4 2.4 1A7.6 7.6 0 0 1 7.5 6L8 3.5h4l.4 2.5a7.6 7.6 0 0 1 2.6 1.5l2.4-1 2 3.4-2 1.6c.1.5.1 1 .1 1.5Z'],
    ];
}

/**
 * Open broken-tool reports waiting on the owner. Shown as a badge on the
 * Reports nav item (every admin page) so a new report is never silent.
 * Returns 0 when the table does not exist yet or the DB is unreachable.
 */
function hg_open_report_count(): int
{
    static $count = null;
    if ($count === null) {
        try {
            $count = (int) hg_db()->query("SELECT COUNT(*) FROM hg_reports WHERE status = 'open'")->fetchColumn();
        } catch (Throwable) {
            $count = 0;
        }
    }
    return $count;
}

function hg_layout_start(string $title, string $active, array $opts = []): void
{
    $admin = hg_admin();
    $today = gmdate('D, j M Y');
    header('Content-Type: text/html; charset=utf-8');
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
    header('X-Robots-Tag: noindex, nofollow');
    header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'");
    ?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title><?= e($title) ?> · Hellagape Admin</title>
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/admin/assets/admin.css">
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <a class="brand" href="/admin/">
      <span class="brand-mark">H</span>
      <span class="brand-text"><strong>Hellagape</strong><small>Admin</small></span>
    </a>
    <nav class="nav">
      <?php foreach (hg_nav_items() as $key => $item): ?>
        <a class="nav-link<?= $key === $active ? ' is-active' : '' ?>" href="/admin/?p=<?= e($key) ?>" aria-label="<?= e($item['label']) ?>" title="<?= e($item['label']) ?>">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="<?= e($item['icon']) ?>"/></svg>
          <span><?= e($item['label']) ?></span>
          <?php if ($key === 'reports' && hg_open_report_count() > 0): ?>
            <span class="nav-badge" aria-label="<?= hg_open_report_count() ?> open reports"><?= hg_open_report_count() ?></span>
          <?php endif; ?>
        </a>
      <?php endforeach; ?>
    </nav>
    <div class="sidebar-foot">
      <a class="nav-link" href="/" target="_blank" rel="noopener" aria-label="View site (opens in a new tab)" title="View site">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 3h7v7h-2V6.4l-8.3 8.3-1.4-1.4L17.6 5H14V3ZM5 5h6v2H7v10h10v-4h2v6H5V5Z"/></svg>
        <span>View site</span>
      </a>
      <a class="nav-link only-mobile" href="/admin/logout.php" aria-label="Sign out" title="Sign out">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 17l5-5-5-5v3H3v4h7v3Zm9-14h-7v2h5v14h-5v2h7V3Z"/></svg>
        <span>Sign out</span>
      </a>
      <div class="who"><span><?= e($admin['username'] ?? '') ?></span><a href="/admin/logout.php">Sign out</a></div>
    </div>
  </aside>
  <div class="content">
    <header class="topbar">
      <div>
        <h1><?= e($title) ?></h1>
        <p class="sub"><?= e($opts['subtitle'] ?? $today . ' · UTC') ?></p>
      </div>
      <div class="topbar-actions"><?= $opts['actions'] ?? '' ?></div>
    </header>
    <main class="main">
<?php
}

function hg_layout_end(array $scripts = []): void
{
    $installed = hg_setting('installed_at');
    $installedTs = $installed !== null ? strtotime($installed) : false;
    ?>
    </main>
    <footer class="foot">
      <span>First-party analytics · cookieless · no personal data stored</span>
      <span><?= $installedTs ? 'Installed ' . e(gmdate('j M Y', $installedTs)) : '' ?></span>
    </footer>
  </div>
</div>
<?php if (in_array('chart', $scripts, true)): ?>
<script src="/admin/assets/chart.umd.min.js"></script>
<?php endif; ?>
<?php foreach ($scripts as $script): ?>
  <?php if ($script !== 'chart'): ?>
    <script src="/admin/assets/<?= e($script) ?>.js"></script>
  <?php endif; ?>
<?php endforeach; ?>
</body>
</html>
<?php
}

/** Render a KPI card. */
function hg_card(string $label, string $value, string $hint = '', string $trend = ''): void
{
    ?>
    <article class="card kpi">
      <span class="kpi-label"><?= e($label) ?></span>
      <strong class="kpi-value"><?= $value ?></strong>
      <span class="kpi-hint"><?= $trend ?> <?= e($hint) ?></span>
    </article>
    <?php
}

function hg_trend(float $now, float $prev): string
{
    if ($prev <= 0) {
        return $now > 0 ? '<span class="trend up">new</span>' : '<span class="trend flat">—</span>';
    }
    $pct = (($now - $prev) / $prev) * 100;
    $cls = $pct > 0.5 ? 'up' : ($pct < -0.5 ? 'down' : 'flat');
    $sign = $pct > 0 ? '+' : '';
    return '<span class="trend ' . $cls . '">' . $sign . number_format($pct, 0) . '%</span>';
}

/** Range switcher shown in the top bar of every report page. */
function hg_range_links(string $page, ?string $extra = null): string
{
    $current = (int) ($_GET['range'] ?? 30);
    $labels = [7 => '7 days', 30 => '30 days', 90 => '90 days'];
    $html = '<div class="seg" role="group" aria-label="Date range">';
    foreach ($labels as $days => $label) {
        $href = '/admin/?p=' . rawurlencode($page) . '&range=' . $days;
        if ($extra !== null && $extra !== '') {
            $href .= '&' . $extra;
        }
        $class = $days === $current ? ' class="is-active"' : '';
        $html .= '<a href="' . e($href) . '"' . $class . '>' . e($label) . '</a>';
    }
    return $html . '</div>';
}

/**
 * Emit chart data as a JSON block. Non-executable, so it satisfies the
 * `script-src 'self'` policy; assets/admin.js reads it.
 */
function hg_chart_block(array $charts): void
{
    if ($charts === []) {
        return;
    }
    echo '<script type="application/json" id="hg-chart-data">'
        . json_encode($charts, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP)
        . '</script>';
}

/** Horizontal proportional bar, used in ranked tables. */
function hg_bar_cell(int|float $value, int|float $max, string $label): string
{
    $pct = $max > 0 ? max(1.5, min(100, ($value / $max) * 100)) : 0;
    return '<td class="num bar-cell"><span class="bar" style="width:' . number_format($pct, 1, '.', '') . '%"></span>'
        . '<span>' . e($label) . '</span></td>';
}
