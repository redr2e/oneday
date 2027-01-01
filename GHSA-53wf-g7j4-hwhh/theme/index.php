<?php
/**
 * Blog index: lists the posts through Timber.
 */

$posts = \Timber\Timber::get_posts();
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Timber Lab</title>
</head>
<body>
<h1>Timber Lab</h1>
<ul class="post-list">
<?php foreach ($posts as $post) : ?>
    <li class="post-item">
        <a href="<?php echo esc_url(get_permalink($post->ID)); ?>"><?php echo esc_html($post->post_title); ?></a>
        <div class="post-excerpt"><?php echo esc_html((string) $post->post_excerpt); ?></div>
        <div class="post-content"><?php echo wp_kses_post($post->post_content); ?></div>
    </li>
<?php endforeach; ?>
</ul>
</body>
</html>
