# GHSA-mr6h-x8mx-qr45 — SQL injection in `Timber::get_post_by()` through a `post_type` array

## What the bug is

Timber 2.x before 2.5.3 builds the title lookup of `Timber::get_post_by()` by
hand:

```php
$sql = "SELECT ID FROM $wpdb->posts WHERE post_title = %s";
$query_args = [$search_value];
if (\is_array($args['post_type'])) {
    $post_type = \esc_sql($args['post_type']);
    $post_type_in_string = "'" . \implode("','", $args['post_type']) . "'";
    $sql .= " AND post_type IN ($post_type_in_string)";
} elseif ('any' !== $args['post_type']) {
    $sql .= ' AND post_type = %s';
    $query_args[] = $args['post_type'];
}
$sql .= ' ORDER BY post_date ASC';
$post_id = $wpdb->get_var($wpdb->prepare($sql, $query_args));
```

The array is escaped into `$post_type`, but the raw `$args['post_type']` is
imploded into the `IN()` list. The fix (commit
`2d109245f610bc13e0f93e23ea130dd70ba8d349`, released in 2.5.3) implodes the
escaped `$post_type` instead.

A string `post_type` is safe (it goes through a `%s` placeholder) and the slug
lookup is safe (`WP_Query`). The title lookup is only reachable when a theme or
plugin forwards request data to `post_type`, for example:

```php
$type = $_GET['type'] ?? 'any';
$post = Timber::get_post_by('title', $_GET['title'] ?? '', ['post_type' => $type]);
```

PHP turns `?type[]=...` into an array, so code that expects a string is exposed
too.

## Impact

If such a call exists, an attacker can break out of the string literal with an
array element such as:

```
type[]=page') OR ('1'='1
```

which turns the query into

```sql
SELECT ID FROM wp_posts
WHERE post_title = '...' AND post_type IN ('page') OR ('1'='1')
ORDER BY post_date ASC
```

Because the page reveals whether a post was found, this is a blind boolean
oracle over arbitrary `SELECT` expressions: any table the WordPress database
user can read (for example `wp_users`, `wp_options`, `wp_posts`) can be dumped
character by character, or read with a time-based payload when the page does
not expose the result. An injected true condition also returns the oldest post
in the table regardless of its status, so drafts and private posts can be
returned by ID.

## Preconditions

- WordPress site running Timber 2.0.0 – 2.5.2.
- Theme or plugin code that passes request data (e.g. `$_GET['type']`) to the
  `post_type` argument of `Timber::get_post_by('title', ...)`.
- Network access to the endpoint that performs the lookup.

## Reproducing with the lab harness

The lab target is a WordPress 7.1.5 / PHP 8.5 site with MariaDB 11.8.10 and a
tiny mu-plugin that exposes a read-only lookup endpoint:

```
GET /?rest_route=/oneday/v1/find&title=<title>&type=<post type or array>
```

The endpoint calls `Timber::get_post_by('title', $title, ['post_type' => $type])`
and answers `{"found":false}` or
`{"found":true,"id":...,"title":...,"post_type":...}`.

The setup installs WordPress, deletes the default content, creates one
published post ("Kill Bill") and stores a random canary value in
`wp_options.oneday_secret_canary` that the endpoint never returns.

## Proof

`poc.py` (standard library only) is run as:

```
python3 -I poc.py <host> <port>
```

It:

1. sends a control lookup with `type[]=page` and a random nonexistent title and
   requires `"found":false`;
2. sends `type[]=page') OR ('1'='1` and requires `"found":true`;
3. sends `type[]=page') OR ('1'='2` and requires `"found":false`;
4. uses the same oracle to binary-search the length and characters of
   `wp_options.oneday_secret_canary` (or, if that option is absent,
   `wp_users.user_login` of user ID 1).

When the bug is present it prints one line:

```
ONEDAY-PROOF: blind SQLi read wp_options.oneday_secret_canary = <value>
```

and exits 0. The value comes from `wp_options`, a table the lookup endpoint
never returns, and can only be recovered because the injected predicate is
evaluated by the database. If `LAB_KEY` is set in the environment, the script
also requires the extracted value to equal it. On a fixed site the injected
lookup answers `"found":false`, nothing is extracted, and the script exits 1.
Connection failures or unexpected responses exit 2.

The `GHSA-mr6h-x8mx-qr45.yaml` nuclei template does the same check with two requests (a
control request and the injected request) and matches only when the control
reports `"found":false` and the injected request reports `"found":true` for a
title that does not exist.

## Fix

Update to Timber 2.5.3 or later. As a workaround, only pass known post type
names from `get_post_types()` to `post_type`.
