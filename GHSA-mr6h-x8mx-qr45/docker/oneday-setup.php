<?php
/**
 * Lab setup for the OneDay Timber harness.
 *
 * Run inside the app container:
 *   php /var/www/html/oneday-setup.php
 *
 * Idempotent: installs WordPress when needed, seeds one published post titled
 * "Kill Bill" and stores a random canary option in wp_options (a table the
 * harness endpoint never exposes). Exits non-zero when it cannot complete so
 * the lab runner keeps retrying while the database is still starting.
 */

$oneday_done = false;

register_shutdown_function(static function () use (&$oneday_done) {
    if (!$oneday_done) {
        fwrite(STDERR, "oneday-setup: did not complete\n");
        exit(1);
    }
});

// Fail loudly when the database is not reachable yet.
$db_host = getenv('WORDPRESS_DB_HOST') ?: 'db';
$db_parts = explode(':', $db_host, 2);
$db_name = $db_parts[0];
$db_port = isset($db_parts[1]) ? (int) $db_parts[1] : 3306;
$socket = @fsockopen($db_name, $db_port, $errno, $errstr, 5);
if (!$socket) {
    fwrite(STDERR, "oneday-setup: database {$db_host} is not reachable: {$errstr}\n");
    exit(10);
}
fclose($socket);

define('WP_INSTALLING', true);

$_SERVER['HTTP_HOST'] = 'localhost';
$_SERVER['SERVER_NAME'] = 'localhost';
$_SERVER['REQUEST_URI'] = '/';
$_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';

require __DIR__ . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';

$pass = getenv('LAB_PASS');
$key = getenv('LAB_KEY');

if (!$pass || !$key) {
    fwrite(STDERR, "oneday-setup: LAB_PASS and LAB_KEY must be set\n");
    exit(2);
}

if (!is_blog_installed()) {
    $result = wp_install('OneDay Timber Lab', 'admin', 'admin@example.test', true, '', $pass);
    if (empty($result['user_id'])) {
        fwrite(STDERR, "oneday-setup: wp_install failed\n");
        exit(3);
    }
    echo "installed\n";
}

global $wpdb;

// Drop the WordPress default content so the seeded post is the only published one.
$defaults = $wpdb->get_col(
    "SELECT ID FROM {$wpdb->posts} WHERE post_title IN ('Hello world!', 'Sample Page', 'Privacy Policy')"
);
foreach ($defaults as $default_id) {
    wp_delete_post((int) $default_id, true);
}

$post_id = (int) $wpdb->get_var($wpdb->prepare(
    "SELECT ID FROM {$wpdb->posts} WHERE post_title = %s AND post_type = 'post' LIMIT 1",
    'Kill Bill'
));

if (!$post_id) {
    $post_id = wp_insert_post([
        'post_title' => 'Kill Bill',
        'post_content' => 'OneDay lab seed post.',
        'post_status' => 'publish',
        'post_type' => 'post',
    ], true);

    if (is_wp_error($post_id)) {
        fwrite(STDERR, 'oneday-setup: post insert failed: ' . $post_id->get_error_message() . "\n");
        exit(4);
    }
    $post_id = (int) $post_id;
}

// Canary stored in wp_options. It is never rendered by the harness endpoint;
// reading it back requires the SQL injection.
update_option('oneday_secret_canary', $key, true);

$uid = (int) $wpdb->get_var("SELECT ID FROM {$wpdb->users} ORDER BY ID ASC LIMIT 1");
$canary = get_option('oneday_secret_canary');

if ($uid < 1 || $canary !== $key) {
    fwrite(STDERR, "oneday-setup: verification failed\n");
    exit(5);
}

$oneday_done = true;
echo "setup ok: post_id={$post_id} user_id={$uid}\n";
