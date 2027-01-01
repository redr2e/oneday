<?php
/**
 * Single post view rendered through Timber.
 */

$post = \Timber\Timber::get_post();
if (!$post) {
    status_header(404);
    exit;
}
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title><?php echo esc_html($post->post_title); ?></title>
</head>
<body>
<article id="post-<?php echo (int) $post->ID; ?>" class="timber-post">
    <h1 class="entry-title"><?php echo esc_html($post->post_title); ?></h1>
    <div class="entry-content"><?php echo wp_kses_post($post->post_content); ?></div>
    <div class="entry-excerpt"><?php echo esc_html((string) $post->post_excerpt); ?></div>
</article>
</body>
</html>
