# GHSA-53wf-g7j4-hwhh: Timber: unauthenticated disclosure of unpublished autosave content via preview query parameters

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: Timber
- Vendor: Timber
- Source: https://github.com/timber/timber
- Affected: 2.0.0 - 2.5.1
- Fixed: 2.5.2
- Tested, vulnerable: 2.1.0
- Tested, fixed: 2.5.2

## The bug

Timber 2.x before 2.5.2 hooks Timber::handle_preview() on the
timber/post/import_data filter. When a request carries `preview` and a
`preview_id` matching the post being built, Timber replaces the post
title, content and excerpt with the latest autosave without checking a
preview nonce or the edit_post capability. An unauthenticated visitor can
read unpublished autosave data of a published post that the theme renders
through Timber, for example on a listing page requested with
`?preview=1&preview_id=<post ID>`.

- Class: Missing access control / information disclosure (CWE-862)
- CVSS: 5.3 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

## What an attacker can do with it

An unauthenticated visitor can read the title, content and excerpt of the latest autosave (unpublished edits) of a published post that the theme renders through Timber, by requesting it with preview=1&preview_id=<post ID>.

- read unpublished autosave title, content and excerpt of published posts rendered through Timber
- harvest pre-publication or embargoed edits without any account

### Taking it further

WordPress' wp_get_post_autosave($post_id) with user id 0 returns the newest autosave of the post regardless of which user wrote it, so an attacker who knows a post ID (theme links expose ?p=<id>) can follow edits before they are published. The bug is read-only: no write, file or code-execution primitive was found or tested. Not tested: draft/pending/private posts (not anonymously queryable on a standard install), multisite, and authenticated low-privilege users (the same missing nonce/capability check would apply to them).

## Preconditions

- Account on the target needed: no
- WordPress site using Timber 2.0.0 - 2.5.1 as its templating library
- a published post with an autosave revision (edits not yet published)
- a page that renders that post through Timber, e.g. a listing/home page or a singular view whose main query does not use ?p= (WordPress redirect_canonical strips preview from ?p= singular requests without a valid preview_nonce)
- network access to the site

## Run the PoC

```sh
nuclei -t GHSA-53wf-g7j4-hwhh.yaml -u http://<host>:<port>
python3 poc.py <host> <port>
```

### What proves it

poc.py fetches the front page, collects post IDs from the theme's post links, and requests /?preview=1&preview_id=<id> anonymously. It prints ONEDAY-PROOF only when the response contains TIMBER-AUTOSAVE-SECRET-4f8c2a71d9, a marker that exists only in the autosave revision: the published post contains TIMBER-PUBLISHED-9b1d7e35c2 instead, and the marker is never sent in the request. The fixed build (Timber 2.5.2) returns only the published content and the PoC exits 1.

Validation: VALIDATED on 2027-01-01. Fires on the vulnerable build: yes. Silent on the fixed build: yes.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
export LAB_PASS="choose-a-value"
git clone https://github.com/timber/timber timber-2.1.0 && git -C timber-2.1.0 checkout -q d353d1912a1a051f47ba2d3f2e3ae1af1e5bed53
git clone https://github.com/timber/timber timber-2.5.2 && git -C timber-2.5.2 checkout -q f179f2ccd3c7e645906a8a33f4b74a3e496c34ff
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:8080/`):

```sh
docker run -d --name db --network lab --env "MARIADB_ROOT_PASSWORD=${LAB_PASS}" --env MARIADB_DATABASE=wordpress --env MARIADB_USER=wpuser --env "MARIADB_PASSWORD=${LAB_PASS}" mariadb:11
docker run -d --name wp --network lab -p 127.0.0.1:8080:80 --env WORDPRESS_DB_HOST=db:3306 --env WORDPRESS_DB_NAME=wordpress --env WORDPRESS_DB_USER=wpuser --env "WORDPRESS_DB_PASSWORD=${LAB_PASS}" --env "LAB_PASS=${LAB_PASS}" wordpress:6.7-php8.2-apache
docker cp theme wp:/var/www/html/wp-content/themes/timber-lab
docker exec wp mkdir -p /var/www/html/wp-content/themes/timber-lab/timber
docker cp timber-2.1.0/src wp:/var/www/html/wp-content/themes/timber-lab/timber/src
docker cp lab/muplugins wp:/var/www/html/wp-content/mu-plugins
docker cp lab/setup wp:/tmp/timber-setup
docker exec wp sh -c 'chown -R www-data:www-data /var/www/html/wp-content/themes/timber-lab /var/www/html/wp-content/mu-plugins && chmod -R a+rX /var/www/html/wp-content/themes/timber-lab /var/www/html/wp-content/mu-plugins'
docker exec wp php /tmp/timber-setup/install.php
docker exec wp php /tmp/timber-setup/seed.php
```

**Fixed / control side** (target `http://127.0.0.1:8080/`):

```sh
docker run -d --name db --network lab --env "MARIADB_ROOT_PASSWORD=${LAB_PASS}" --env MARIADB_DATABASE=wordpress --env MARIADB_USER=wpuser --env "MARIADB_PASSWORD=${LAB_PASS}" mariadb:11
docker run -d --name wp --network lab -p 127.0.0.1:8080:80 --env WORDPRESS_DB_HOST=db:3306 --env WORDPRESS_DB_NAME=wordpress --env WORDPRESS_DB_USER=wpuser --env "WORDPRESS_DB_PASSWORD=${LAB_PASS}" --env "LAB_PASS=${LAB_PASS}" wordpress:6.7-php8.2-apache
docker cp theme wp:/var/www/html/wp-content/themes/timber-lab
docker exec wp mkdir -p /var/www/html/wp-content/themes/timber-lab/timber
docker cp timber-2.5.2/src wp:/var/www/html/wp-content/themes/timber-lab/timber/src
docker cp lab/muplugins wp:/var/www/html/wp-content/mu-plugins
docker cp lab/setup wp:/tmp/timber-setup
docker exec wp sh -c 'chown -R www-data:www-data /var/www/html/wp-content/themes/timber-lab /var/www/html/wp-content/mu-plugins && chmod -R a+rX /var/www/html/wp-content/themes/timber-lab /var/www/html/wp-content/mu-plugins'
docker exec wp php /tmp/timber-setup/install.php
docker exec wp php /tmp/timber-setup/seed.php
```

Services may need a while to start: repeat a failing `docker exec` until it succeeds.

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/timber/timber/security/advisories/GHSA-53wf-g7j4-hwhh
- https://github.com/timber/timber/commit/b4c91dbe7faaaf1eb4471d0642ac04a6715bd54f
