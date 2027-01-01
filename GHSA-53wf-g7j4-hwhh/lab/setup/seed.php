<?php
/**
 * Seeds the WordPress database for the Timber preview lab:
 *  - activates the "timber-lab" theme (which bundles the Timber library)
 *  - leaves exactly one published post on the blog home
 *  - creates an autosave revision for that post carrying a distinctive marker
 *
 * Idempotent. Exits non-zero while WordPress is not installed yet.
 */

$docroot = '/var/www/html';
require_once $docroot . '/wp-load.php';

if (!is_blog_installed()) {
    fwrite(STDERR, "wordpress not installed yet\n");
    exit(1);
}

const TIMBER_LAB_SECRET_MARKER = 'TIMBER-AUTOSAVE-SECRET-4f8c2a71d9';
const TIMBER_LAB_SECRET_TITLE = 'Timber Lab Autosave Secret Title';
const TIMBER_LAB_PUBLISHED_MARKER = 'TIMBER-PUBLISHED-9b1d7e35c2';

$theme = 'timber-lab';
if (get_option('stylesheet') !== $theme || get_option('template') !== $theme) {
    switch_theme($theme);
    update_option('stylesheet', $theme);
    update_option('template', $theme);
}

// Plain permalinks: /?p=<id>.
update_option('permalink_structure', '');

// Make sure the theme's Timber bootstrap is loaded in this CLI process too.
if (!class_exists('\\Timber\\Timber')) {
    require_once get_theme_root() . '/' . $theme . '/functions.php';
}

wp_set_current_user(1);

$target_id = (int) get_option('timber_lab_target_post_id');
$target = $target_id ? get_post($target_id) : null;

if (!$target || $target->post_type !== 'post') {
    $target_id = wp_insert_post([
        'post_title' => 'Timber Lab Published Post',
        'post_content' => "This is the published content of the Timber lab post.\n\n" . TIMBER_LAB_PUBLISHED_MARKER,
        'post_excerpt' => 'Published excerpt.',
        'post_status' => 'publish',
        'post_type' => 'post',
        'post_author' => 1,
        'post_name' => 'timber-lab-preview-target',
        'comment_status' => 'closed',
        'ping_status' => 'closed',
    ], true);
    if (is_wp_error($target_id)) {
        fwrite(STDERR, 'insert failed: ' . $target_id->get_error_message() . "\n");
        exit(1);
    }
    update_option('timber_lab_target_post_id', $target_id);
    $target = get_post($target_id);
}

// Keep only the target post published so the blog home lists exactly one post.
$others = get_posts([
    'post_type' => 'post',
    'post_status' => 'any',
    'numberposts' => -1,
    'exclude' => [$target_id],
]);
foreach ($others as $other) {
    if ($other->post_status !== 'trash') {
        wp_delete_post($other->ID, true);
    }
}

// Ensure an autosave revision exists (created by admin user 1).
$autosave = wp_get_post_autosave($target_id, 1);
if (!$autosave) {
    $revision_id = _wp_put_post_revision([
        'ID' => $target_id,
        'post_title' => TIMBER_LAB_SECRET_TITLE,
        'post_content' => TIMBER_LAB_SECRET_MARKER,
        'post_excerpt' => 'TIMBER-AUTOSAVE-EXCERPT-4f8c2a71d9',
        'post_modified' => current_time('mysql'),
        'post_modified_gmt' => current_time('mysql', true),
    ], true);
    if (is_wp_error($revision_id)) {
        fwrite(STDERR, 'revision failed: ' . $revision_id->get_error_message() . "\n");
        exit(1);
    }
}

echo "target_post_id={$target_id}\n";
exit(0);
