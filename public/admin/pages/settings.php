<?php
/**
 * Settings — credentials, automation, retention, exports.
 */

declare(strict_types=1);

require_once __DIR__ . '/../inc/mcp.php';

$notice = '';
$error = '';
$mcpNewToken = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    hg_csrf_check();
    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'password') {
        $current = (string) ($_POST['current'] ?? '');
        $next = (string) ($_POST['next'] ?? '');
        $repeat = (string) ($_POST['repeat'] ?? '');
        $admin = hg_admin();

        $stmt = hg_db()->prepare('SELECT pass_hash FROM hg_admins WHERE id = ?');
        $stmt->execute([(int) $admin['id']]);
        $hash = (string) $stmt->fetchColumn();

        if (!password_verify($current, $hash)) {
            $error = 'Current password is wrong.';
        } elseif (strlen($next) < 12) {
            $error = 'Use at least 12 characters.';
        } elseif ($next !== $repeat) {
            $error = 'The two new passwords do not match.';
        } else {
            hg_db()->prepare('UPDATE hg_admins SET pass_hash = ? WHERE id = ?')
                ->execute([password_hash($next, PASSWORD_DEFAULT), (int) $admin['id']]);
            hg_session();
            session_regenerate_id(true);
            $notice = 'Password updated.';
        }
    }

    if ($action === 'report_email') {
        $email = trim(is_string($_POST['report_email'] ?? null) ? $_POST['report_email'] : '');
        if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            $error = 'That does not look like a valid email address.';
        } elseif (strlen($email) > 191) {
            $error = 'That email address is too long.';
        } else {
            // Stored in the database (hg_settings), so it survives deploys
            // that replace admin/config.php. Empty = email copies off.
            hg_set_setting('report_email', $email);
            $notice = $email === ''
                ? 'Report emails turned off. Reports still appear under Reports.'
                : 'Report emails will go to ' . $email . '.';
        }
    }

    if ($action === 'report_email_test') {
        $to = hg_report_email();
        if ($to === '') {
            $error = 'Save a report email first, then send a test.';
        } elseif (@mail($to, 'Hellagape: report email test', "This is a test from Admin → Settings.\n\nBroken-tool report copies will be sent to this address.\nAll reports: https://hellagape.com/admin/?p=reports", ['Content-Type' => 'text/plain; charset=utf-8'])) {
            $notice = 'Test email sent to ' . $to . '. Check your inbox (and spam).';
        } else {
            $error = 'The server could not send the test email. Reports still appear under Reports.';
        }
    }

    if ($action === 'mcp_generate') {
        // Generate or rotate: only the SHA-256 hash is stored (database,
        // so deploys can't wipe it). The token itself is shown once,
        // in this response only — it is never saved or logged.
        $mcpNewToken = hg_mcp_generate_token();
        hg_set_setting('mcp_token_hash', hg_mcp_token_hash($mcpNewToken));
        hg_set_setting('mcp_token_created_at', gmdate('c'));
        $notice = 'MCP token generated. Copy it now — it will not be shown again. Any previous token stopped working.';
    }

    if ($action === 'mcp_revoke') {
        hg_set_setting('mcp_token_hash', '');
        hg_set_setting('mcp_token_created_at', '');
        $notice = 'MCP token revoked. The MCP endpoint is disabled until you generate a new token.';
    }

    if ($action === 'cleanup') {
        $deleted = hg_cleanup();
        $notice = 'Cleanup done: ' . hg_fmt_int($deleted['pageviews']) . ' pageviews, '
            . hg_fmt_int($deleted['events']) . ' events, '
            . hg_fmt_int($deleted['uptime']) . ' probes removed.';
    }

    if ($action === 'sync') {
        $notice = 'Catalogue synced: ' . hg_fmt_int(hg_sync_tools()) . ' tools.';
    }
}

$config = hg_config();
$counts = [
    'pageviews' => (int) hg_db()->query('SELECT COUNT(*) FROM hg_pageviews')->fetchColumn(),
    'events' => (int) hg_db()->query('SELECT COUNT(*) FROM hg_events')->fetchColumn(),
    'searches' => (int) hg_db()->query('SELECT COUNT(*) FROM hg_searches')->fetchColumn(),
    'tools' => (int) hg_db()->query('SELECT COUNT(*) FROM hg_tools')->fetchColumn(),
    'uptime' => (int) hg_db()->query('SELECT COUNT(*) FROM hg_uptime')->fetchColumn(),
    'revenue' => (int) hg_db()->query('SELECT COUNT(*) FROM hg_revenue')->fetchColumn(),
];
$oldest = hg_db()->query('SELECT MIN(day) FROM hg_pageviews')->fetchColumn();
$cronUrl = rtrim((string) $config['site_url'], '/') . '/api/cron.php?key=' . urlencode((string) $config['cron_key']);
$mcpEnabled = (hg_setting('mcp_token_hash') ?? '') !== '';
$mcpUrl = rtrim((string) $config['site_url'], '/') . '/api/mcp.php';
// Client config snippet for the MCP card. Right after generating, it
// carries the real token (same show-once response, same exposure as the
// token field); otherwise it carries an env-var placeholder to replace.
$mcpConfigSnippet = (string) json_encode([
    'mcpServers' => [
        'hellagape' => [
            'type' => 'http',
            'url' => $mcpUrl,
            'headers' => [
                'Authorization' => 'Bearer ' . ($mcpNewToken !== '' ? $mcpNewToken : '${HELLAGAPE_MCP_TOKEN}'),
            ],
        ],
    ],
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

hg_layout_start('Settings', 'settings', [
    'subtitle' => 'credentials · report emails · automation · retention · exports',
]);
?>

<?php if ($notice !== ''): ?><div class="alert ok"><?= e($notice) ?></div><?php endif; ?>
<?php if ($error !== ''): ?><div class="alert error" role="alert"><?= e($error) ?></div><?php endif; ?>

<section class="grid cols-2">
  <article class="card">
    <div class="card-head"><h2>Password</h2><span class="hint">signed in as <?= e((string) (hg_admin()['username'] ?? '')) ?></span></div>
    <form method="post">
      <input type="hidden" name="csrf" value="<?= e(hg_csrf_token()) ?>">
      <input type="hidden" name="action" value="password">
      <label>Current password<input type="password" name="current" required autocomplete="current-password"></label>
      <label>New password<input type="password" name="next" required minlength="12" autocomplete="new-password"></label>
      <label>Repeat new password<input type="password" name="repeat" required minlength="12" autocomplete="new-password"></label>
      <button class="btn primary" type="submit">Update password</button>
    </form>
  </article>

  <article class="card">
    <div class="card-head"><h2>Automation</h2><span class="hint">one cron entry</span></div>
    <p class="small" style="margin:0 0 10px">
      Add this URL as a cron job in hPanel (every 15 minutes), or call it from any scheduler.
      It runs the uptime probes and the retention cleanup.
    </p>
    <label>Cron URL
      <input type="text" readonly data-select value="<?= e($cronUrl) ?>" style="font-family:var(--mono);font-size:16px;min-height:44px">
    </label>
    <p class="small muted" style="margin:0">
      Keep this secret — anyone with the key can trigger probes. Rotate it by editing
      <code>cron_key</code> in <code>admin/config.php</code>.
    </p>
    <hr class="sep">
    <div class="row">
      <span class="small muted">Last cleanup: <?= e(hg_setting('last_cleanup_at') !== null ? hg_ago((string) hg_setting('last_cleanup_at')) : 'never') ?></span>
      <span class="spacer"></span>
      <form method="post" style="margin:0">
        <input type="hidden" name="csrf" value="<?= e(hg_csrf_token()) ?>">
        <input type="hidden" name="action" value="cleanup">
        <button class="btn sm" type="submit">Run cleanup now</button>
      </form>
    </div>
    <p class="small muted" style="margin:10px 0 0">
      Retention: pageviews <?= e((string) $config['retention']['pageviews']) ?> days,
      events <?= e((string) $config['retention']['events']) ?> days,
      probes <?= e((string) $config['retention']['uptime']) ?> days.
    </p>
  </article>
</section>

<section class="grid cols-2" style="margin-top:14px">
  <article class="card">
    <div class="card-head"><h2>Report emails</h2><span class="hint" style="color:var(--ink-2)"><?= hg_report_email() !== '' ? 'on' : 'off' ?></span></div>
    <p class="small" style="margin:0 0 10px">
      Get an email copy of every broken-tool report. Reports always appear
      under <a href="/admin/?p=reports">Reports</a> either way. This is saved
      in the database, so it survives site deploys.
    </p>
    <form method="post">
      <input type="hidden" name="csrf" value="<?= e(hg_csrf_token()) ?>">
      <input type="hidden" name="action" value="report_email">
      <label>Email for report copies
        <input type="email" name="report_email" value="<?= e(hg_report_email()) ?>"
               placeholder="you@example.com" autocomplete="email" inputmode="email"
               maxlength="191" aria-describedby="report-email-help">
      </label>
      <button class="btn primary" type="submit">Save report email</button>
      <button class="btn" type="submit" name="action" value="report_email_test" formnovalidate>Send test email</button>
      <p class="small" id="report-email-help" style="margin:10px 0 0;color:var(--ink-2)">Leave empty and save to turn email copies off.</p>
    </form>
  </article>

  <article class="card">
    <div class="card-head"><h2>MCP control</h2><span class="hint" style="color:var(--ink-2)"><?= $mcpEnabled ? 'enabled' : 'disabled' ?></span></div>
    <p class="small" style="margin:0 0 10px">
      Let an MCP client (Claude, Codex, …) read reports and analytics and
      manage report status. The endpoint stays <strong>disabled</strong>
      until you generate a token. Only the token's hash is stored, in the
      database, so it survives deploys. Anyone with the token has this
      access — treat it like a password, and rotate it if it leaks.
    </p>
    <label>MCP endpoint URL
      <input type="text" id="mcp-endpoint-url" readonly data-select value="<?= e($mcpUrl) ?>" style="font-family:var(--mono);font-size:16px;min-height:44px">
    </label>
    <div class="copy-row">
      <button class="btn" type="button" data-copy-target="mcp-endpoint-url" style="min-height:44px">Copy endpoint URL</button>
      <span class="small muted" data-copy-status aria-live="polite"></span>
    </div>
    <?php if ($mcpNewToken !== ''): ?>
      <div class="alert ok" role="alert" style="margin:0 0 10px">
        <strong>Copy your MCP token now — shown once only.</strong>
        <label style="margin:8px 0 0">Bearer token
          <input type="text" id="mcp-token" readonly data-select value="<?= e($mcpNewToken) ?>"
                 style="font-family:var(--mono);font-size:16px;min-height:44px"
                 aria-describedby="mcp-token-help" autocomplete="off" spellcheck="false">
        </label>
        <div class="copy-row">
          <button class="btn primary" type="button" data-copy-target="mcp-token" style="min-height:44px">Copy token</button>
          <span class="small" data-copy-status aria-live="polite"></span>
        </div>
        <p class="small" id="mcp-token-help" style="margin:8px 0 0">
          Send it as <code>Authorization: Bearer &lt;token&gt;</code>. If you lose it,
          generate a new one below — the old one stops working.
        </p>
      </div>
    <?php endif; ?>
    <label>Client config snippet
      <textarea id="mcp-config-snippet" readonly data-select rows="10" spellcheck="false"
                style="font-family:var(--mono);font-size:16px;line-height:1.45"
                aria-describedby="mcp-config-help"><?= e($mcpConfigSnippet) ?></textarea>
    </label>
    <div class="copy-row">
      <button class="btn" type="button" data-copy-target="mcp-config-snippet" style="min-height:44px">Copy config snippet</button>
      <span class="small muted" data-copy-status aria-live="polite"></span>
    </div>
    <p class="small muted" id="mcp-config-help" style="margin:0 0 10px">
      Paste into your MCP client's config (field names vary by client).
      <?php if ($mcpNewToken !== ''): ?>
        This snippet contains your new token — treat it like a password
        and never commit it.
      <?php else: ?>
        Replace <code>${HELLAGAPE_MCP_TOKEN}</code> with your token, ideally
        via your client's secret/env store rather than a committed file.
      <?php endif; ?>
    </p>
    <p class="small muted" style="margin:0 0 10px">
      Status: <?= $mcpEnabled ? 'enabled' : 'disabled — no token generated yet' ?>
      <?php if ($mcpEnabled && (hg_setting('mcp_token_created_at') ?? '') !== ''): ?>
        · token created <?= e(hg_ago((string) hg_setting('mcp_token_created_at'))) ?>
      <?php endif; ?>
      · last used: <?= e(hg_setting('mcp_last_used_at') !== null ? hg_ago((string) hg_setting('mcp_last_used_at')) : 'never') ?><?= (hg_setting('mcp_last_tool') ?? '') !== '' ? ' (' . e((string) hg_setting('mcp_last_tool')) . ')' : '' ?>
    </p>
    <form method="post" style="margin:0">
      <input type="hidden" name="csrf" value="<?= e(hg_csrf_token()) ?>">
      <button class="btn primary" type="submit" name="action" value="mcp_generate" style="min-height:44px"
              <?php if ($mcpEnabled): ?>data-confirm="Generate a new MCP token? The current token stops working immediately."<?php endif; ?>>
        <?= $mcpEnabled ? 'Rotate token' : 'Generate token' ?>
      </button>
      <?php if ($mcpEnabled): ?>
        <button class="btn danger" type="submit" name="action" value="mcp_revoke" style="min-height:44px"
                data-confirm="Revoke the MCP token? MCP access stops until you generate a new token.">
          Revoke
        </button>
      <?php endif; ?>
    </form>
  </article>

  <article class="card">
    <div class="card-head"><h2>Data</h2><span class="hint"><?= $oldest ? 'since ' . e((string) $oldest) : 'empty' ?></span></div>
    <table>
      <tbody>
        <tr><td>Pageviews</td><td class="num"><?= e(hg_fmt_int($counts['pageviews'])) ?></td><td class="num"><a href="/admin/export.php?what=pageviews">CSV</a></td></tr>
        <tr><td>Events</td><td class="num"><?= e(hg_fmt_int($counts['events'])) ?></td><td class="num"><a href="/admin/export.php?what=events">CSV</a></td></tr>
        <tr><td>Searches</td><td class="num"><?= e(hg_fmt_int($counts['searches'])) ?></td><td class="num"><a href="/admin/export.php?what=searches">CSV</a></td></tr>
        <tr><td>Tools</td><td class="num"><?= e(hg_fmt_int($counts['tools'])) ?></td><td class="num"><a href="/admin/export.php?what=tools">CSV</a></td></tr>
        <tr><td>Uptime probes</td><td class="num"><?= e(hg_fmt_int($counts['uptime'])) ?></td><td class="num"><a href="/admin/export.php?what=uptime">CSV</a></td></tr>
        <tr><td>Revenue entries</td><td class="num"><?= e(hg_fmt_int($counts['revenue'])) ?></td><td class="num"><a href="/admin/export.php?what=revenue">CSV</a></td></tr>
      </tbody>
    </table>
    <hr class="sep">
    <form method="post" class="row" style="margin:0">
      <input type="hidden" name="csrf" value="<?= e(hg_csrf_token()) ?>">
      <input type="hidden" name="action" value="sync">
      <button class="btn sm" type="submit">Sync tool catalogue</button>
      <span class="small muted">Last sync: <?= e(hg_setting('tools_synced_at') !== null ? hg_ago((string) hg_setting('tools_synced_at')) : 'never') ?></span>
    </form>
  </article>

  <article class="card">
    <div class="card-head"><h2>Deployment</h2><span class="hint">read-only</span></div>
    <table>
      <tbody>
        <tr><td>Site</td><td class="num mono"><?= e((string) $config['site_url']) ?></td></tr>
        <tr><td>Database</td><td class="num mono"><?= e((string) $config['db']['name']) ?></td></tr>
        <tr><td>DB user</td><td class="num mono"><?= e((string) $config['db']['user']) ?></td></tr>
        <tr><td>PHP</td><td class="num mono"><?= e(PHP_VERSION) ?></td></tr>
        <tr><td>Schema version</td><td class="num mono">v<?= e((string) (hg_setting('schema_version') ?? '0')) ?></td></tr>
        <tr><td>Installed</td><td class="num mono"><?= e((string) (hg_setting('installed_at') ?? '—')) ?></td></tr>
      </tbody>
    </table>
    <hr class="sep">
    <p class="small muted" style="margin:0">
      The admin app is a plain PHP + MySQL application shipped inside the static export.
      It never loads third-party scripts, sets no tracking cookies, and stores no IP addresses.
    </p>
  </article>
</section>

<?php hg_layout_end(['admin']); ?>
