<?php
/**
 * CLI token management for the Hellagape MCP server.
 *
 * Packaging addition (not part of the upstream hellagape-tools tree):
 * the live site generates/rotates/revokes its token in
 * Admin -> Settings -> MCP control (see public/admin/pages/settings.php,
 * included here as a reference copy). A standalone install of just this
 * package has no admin shell, so this script performs the exact same
 * writes the Settings page performs, using the same upstream helpers:
 *
 *   php bin/mcp-token.php generate   # create or rotate (old token dies)
 *   php bin/mcp-token.php revoke     # disable the endpoint
 *   php bin/mcp-token.php status     # enabled? created / last used?
 *
 * Only the token's SHA-256 hash is stored (hg_settings.mcp_token_hash);
 * the token itself is printed once by `generate` and never stored.
 * Requires public/admin/config.php (copy config.sample.php and fill it
 * in) and a reachable MySQL database. CLI only — refuses to run over HTTP.
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require __DIR__ . '/../public/admin/inc/bootstrap.php';
require __DIR__ . '/../public/admin/inc/mcp.php';

$command = $argv[1] ?? '';

if (!in_array($command, ['generate', 'revoke', 'status'], true)) {
    fwrite(STDERR, "Usage: php bin/mcp-token.php generate|revoke|status\n");
    exit(2);
}

try {
    hg_migrate();

    if ($command === 'generate') {
        $token = hg_mcp_generate_token();
        hg_set_setting('mcp_token_hash', hg_mcp_token_hash($token));
        hg_set_setting('mcp_token_created_at', gmdate('c'));
        echo "MCP token generated. Copy it now — it will not be shown again.\n";
        echo "Any previous token stopped working.\n\n";
        echo $token . "\n\n";
        echo "Store it in your MCP client's secret store / environment\n";
        echo "(e.g. HELLAGAPE_MCP_TOKEN). Never commit it.\n";
    } elseif ($command === 'revoke') {
        hg_set_setting('mcp_token_hash', '');
        hg_set_setting('mcp_token_created_at', '');
        echo "MCP token revoked. The endpoint is disabled until you generate a new token.\n";
    } elseif ($command === 'status') {
        $enabled = (hg_setting('mcp_token_hash') ?? '') !== '';
        echo 'MCP endpoint: ' . ($enabled ? 'enabled' : 'disabled (no token)') . "\n";
        echo 'Token created: ' . (hg_setting('mcp_token_created_at') ?: 'never') . "\n";
        echo 'Last used: ' . (hg_setting('mcp_last_used_at') ?: 'never');
        $lastTool = hg_setting('mcp_last_tool') ?? '';
        echo $lastTool !== '' ? " ($lastTool)\n" : "\n";
    } else {
        fwrite(STDERR, "Usage: php bin/mcp-token.php generate|revoke|status\n");
        exit(2);
    }
} catch (Throwable $e) {
    fwrite(STDERR, 'Error: ' . $e->getMessage() . "\n");
    exit(1);
}
