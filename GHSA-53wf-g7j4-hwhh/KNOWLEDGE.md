# Timber (GHSA-53wf-g7j4-hwhh) — unauthenticated autosave disclosure via preview parameters

## What the bug is

Timber 2.x registers `Timber::handle_preview()` on the `timber/post/import_data`
filter, which runs for every post Timber builds (`Timber\Post::build()`). In
Timber 2.0.0 – 2.5.1 the handler does:

1. return early unless `$_GET['preview']` and `$_GET['preview_id']` are both set;
2. return early unless the `preview_id` equals the ID of the post being built;
3. call `wp_get_post_autosave($preview_post_id)` and, if an autosave exists,
   overwrite the post's `post_content`, `post_title` and `post_excerpt` with the
   autosave's values.

There is no `preview_nonce` verification and no `edit_post` capability check.
WordPress' `wp_get_post_autosave($post_id)` with the default `$user_id = 0` returns
the newest autosave of the post regardless of which user wrote it, so the data is
handed to completely anonymous visitors.

WordPress core only applies its own preview (`_set_preview()`) after
`_show_post_preview()` has verified a `preview_nonce` for the post, so this is
Timber-specific behaviour, not a core issue.

The fix (2.5.2, commit `b4c91dbe7faaaf1eb4471d0642ac04a6715bd54f`) requires
`wp_verify_nonce($_GET['preview_nonce'], 'post_preview_' . $preview_post_id)` and
`current_user_can('edit_post', $preview_post_id)` before the autosave is applied.

- Affected: Timber 2.0.0 – 2.5.1
- Fixed: Timber 2.5.2
- Timber 1.x is not affected.

## What an attacker gets

The title, content and excerpt of the latest autosave of any published post that
the theme renders through Timber. In practice that is unpublished work in
progress: embargoed announcements, corrections, draft copy, etc. The disclosure
is read-only.

The attacker needs the post ID. Standard WordPress themes expose it in post links
(`?p=<id>`); it is also common in REST responses, feeds and admin-ajax output.

## Request

On a Timber theme whose listing (or any page calling `Timber::get_posts()` /
`Timber::get_post()`) includes the target post:

```
GET /?preview=1&preview_id=<post ID> HTTP/1.1
Host: <target>
```

The response renders the autosave title/content/excerpt instead of the published
values.

Note: on a singular `?p=<id>` request, WordPress' `redirect_canonical()` removes
`preview` from the URL when there is no valid `preview_nonce` for a published
post (`wp-includes/canonical.php`), so that URL shape normally redirects and does
not reach the vulnerable code with `preview` still set. Listing/home queries (and
singular queries that use `?name=<slug>` rather than `?p=`) keep `is_preview()`
true and are the working anonymous entry points.

## Proof

`poc.py`:

```
python3 -I poc.py <host> <port>
```

- fetches `http://<host>:<port>/` (the Timber-rendered front page);
- extracts post IDs from links of the form `...?p=<id>`;
- requests `/?preview=1&preview_id=<id>` for each ID, without cookies;
- prints `ONEDAY-PROOF: ...` and exits 0 when the response contains the
  autosave-only marker planted in the test post (`TIMBER-AUTOSAVE-SECRET-...`);
- exits 1 when no autosave marker is disclosed (e.g. Timber 2.5.2);
- exits 2 on connection errors or unexpected responses.

The marker is never present in the published post and is never sent in a request,
so its appearance in an anonymous response can only come from the autosave.

## Nuclei template

`GHSA-53wf-g7j4-hwhh.yaml` performs the same two steps: it extracts a post ID from the
front-page post links and requests `/?preview=1&preview_id=<id>`, matching on
HTTP 200, the autosave-only marker and the site marker. On the vulnerable build
it prints `MATCH`; on the fixed build `NO MATCH`.

To adapt it to another site, replace the marker words with a string that exists
only in the target's autosave (or compare the published post body with the
preview response).

## Test reproduction summary

- WordPress 6.7 (official `wordpress:6.7-php8.2-apache` image) + MariaDB 11.
- A minimal theme that calls `Timber::get_post()` / `Timber::get_posts()` and
  prints title, excerpt and content.
- Timber 2.1.0 (vulnerable) or 2.5.2 (fixed) copied into the theme, loaded with a
  small PSR-4 autoloader (`Timber\` → `timber/src/`); no Composer or Twig needed
  because the theme does not render Twig templates.
- One published post plus one autosave revision for it.
- Vulnerable build: `GET /?preview=1&preview_id=<id>` returns the autosave title,
  excerpt and content. Fixed build: the same request returns the published values.

## Notes and limits

- The bug is a read primitive only; no write or code execution follows from it.
- Drafts, pending or private posts are not normally queryable by anonymous users;
  only published posts with an autosave were tested.
- Authenticated low-privilege users (e.g. subscribers) are also subject to the
  missing capability check, since the fixed code additionally requires
  `edit_post`.
