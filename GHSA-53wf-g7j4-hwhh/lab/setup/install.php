<?php
/**
 * Headless WordPress installer for the Timber preview lab.
 *
 * Runs inside the "wp" container (official wordpress image). Waits for the
 * database, then installs WordPress with the admin password taken from the
 * LAB_PASS environment variable. Idempotent; exits non-zero while the database
 * is not reachable yet so the runner retries.
 */

$docroot = '/var/www/html';

$db_host = getenv('WORDPRESS_DB_HOST') ?: 'db:3306';
$db_user = getenv('WORDPRESS_DB_USER') ?: 'wpuser';
$db_pass = getenv('WORDPRESS_DB_PASSWORD') ?: '';
$db_name = getenv('WORDPRESS_DB_NAME') ?: 'wordpress';

$parts = explode(':', $db_host);
$host = $parts[0];
$port = isset($parts[1]) ? (int) $parts[1] : 3306;

$connected = false;
for ($i = 0; $i < 20; $i++) {
    $conn = @mysqli_connect($host, $db_user, $db_pass, $db_name, $port);
    if ($conn) {
        mysqli_close($conn);
        $connected = true;
        break;
    }
    sleep(1);
}

if (!$connected) {
    fwrite(STDERR, "database not ready at {$db_host}\n");
    exit(1);
}

// wp_guess_url() needs a host; in CLI it would otherwise store an empty siteurl.
$_SERVER['HTTP_HOST'] = 'localhost';
$_SERVER['SERVER_NAME'] = 'localhost';
$_SERVER['REQUEST_URI'] = '/';

define('WP_INSTALLING', true);
require_once $docroot . '/wp-load.php';
require_once $docroot . '/wp-admin/includes/upgrade.php';

if (is_blog_installed()) {
    echo "wordpress already installed\n";
    exit(0);
}

$admin_pass = getenv('LAB_PASS');
if (!$admin_pass) {
    fwrite(STDERR, "LAB_PASS environment variable is missing\n");
    exit(1);
}

$result = wp_install('Timber Lab', 'admin', 'admin@example.com', true, '', $admin_pass);
if (is_wp_error($result)) {
    fwrite(STDERR, 'install failed: ' . $result->get_error_message() . "\n");
    exit(1);
}

// The bundled mu-plugin overrides these with the request host for HTTP requests;
// store a usable fallback for CLI runs.
update_option('siteurl', 'http://localhost');
update_option('home', 'http://localhost');

echo "wordpress installed\n";
exit(0);
