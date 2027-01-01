<?php
/**
 * Plugin Name: OneDay Timber harness
 * Description: Lab-only example of theme/plugin code that passes request data to
 *              Timber::get_post_by( 'title', ... ) as described in GHSA-mr6h-x8mx-qr45.
 *
 * The harness exposes a tiny read-only lookup endpoint:
 *   GET /?rest_route=/oneday/v1/find&title=<post title>&type=<post type or array>
 *
 * It never writes anything. It only mirrors the call an ordinary theme or plugin
 * makes when it forwards a request parameter to `post_type`.
 */

if (!defined('ABSPATH')) {
    exit;
}

$oneday_autoload = __DIR__ . '/../plugins/timber/vendor/autoload.php';
if (is_readable($oneday_autoload)) {
    require_once $oneday_autoload;
}

add_action('plugins_loaded', static function () {
    if (class_exists('Timber\\Timber')) {
        \Timber\Timber::init();
    }
}, 0);

add_action('rest_api_init', static function () {
    register_rest_route('oneday/v1', '/find', [
        'methods' => 'GET',
        'permission_callback' => '__return_true',
        'callback' => 'oneday_find_post',
    ]);
});

function oneday_find_post(WP_REST_Request $request)
{
    $title = $request->get_param('title');
    $type = $request->get_param('type');

    if (null === $type) {
        $type = 'any';
    }

    if (null === $title) {
        $title = '';
    }

    $post = \Timber\Timber::get_post_by('title', (string) $title, ['post_type' => $type]);

    if (!$post) {
        return new WP_REST_Response(['found' => false], 200);
    }

    return new WP_REST_Response([
        'found' => true,
        'id' => $post->ID,
        'title' => $post->title(),
        'post_type' => $post->post_type,
    ], 200);
}
