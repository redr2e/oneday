# GHSA-mr6h-x8mx-qr45: Timber: SQL injection in Timber::get_post_by() through a post_type array

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: Timber
- Vendor: Timber
- Source: https://github.com/timber/timber
- Affected: 2.0.0 - 2.5.2 (tested 2.1.0)
- Fixed: 2.5.3
- Tested, vulnerable: 2.1.0
- Tested, fixed: 2.5.3

## The bug

Timber 2.x before 2.5.3 escapes the post_type array into $post_type, but then
implodes the raw $args['post_type'] into the SQL IN() list of the title lookup
in Timber::get_post_by(). When a theme or plugin forwards request data to
post_type (for example $_GET['type']), PHP's array syntax lets an attacker
break out of the string literal and inject a boolean expression into the
SELECT. The lookup becomes a blind SQL injection oracle that can read any
table the WordPress database user can read.

- Class: SQL injection (CWE-89)
- CVSS: 6.5 `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:L`

## What an attacker can do with it

When a theme or plugin forwards request data to the post_type argument of Timber::get_post_by('title', ...), an attacker can inject SQL into the post title lookup and use the page's found/not-found answer as a blind boolean oracle to read any table the WordPress database user can read.

- boolean (found / not found) oracle over arbitrary SELECT expressions in the WordPress database
- read any table the WordPress database user can read, for example wp_users and wp_options
- make the lookup return the oldest post in wp_posts regardless of post type or status (drafts and private posts included)

### Taking it further

The oracle can be turned into a full blind dump of wp_users (user_login, user_email, user_pass hashes); a captured admin hash could then be cracked offline and used for a wp-admin login, but neither the hash dump nor the login step was tested. A time-based SLEEP() variant would cover pages that do not reveal whether a post was found; it was not tested. The injected SQL runs inside a single SELECT through $wpdb->prepare(), so no data modification was demonstrated.

## Preconditions

- Account on the target needed: no
- WordPress site running Timber 2.0.0 - 2.5.2
- theme or plugin code that passes request data (for example $_GET['type']) to the post_type argument of Timber::get_post_by('title', ...)
- PHP's ?type[]=... array syntax reaches that argument
- network access to the endpoint that performs the lookup

## Run the PoC

```sh
nuclei -t GHSA-mr6h-x8mx-qr45.yaml -u http://<host>:<port>
python3 poc.py <host> <port>
```

Variables of `GHSA-mr6h-x8mx-qr45.yaml` (set with `-var name=value`): `route` (default `/?rest_route=/oneday/v1/find`).

### What proves it

poc.py sends a control request (type[]=page, random nonexistent title) that must answer found:false, then the injected request (type[]=page') OR ('1'='1) that answers found:true, then uses the same oracle to blind-extract wp_options.oneday_secret_canary, a random value the endpoint never returns, and prints it as ONEDAY-PROOF. Nothing but the injected SQL predicate can make a nonexistent title return a post or expose that option; on Timber 2.5.3 the injected request answers found:false and nothing is extracted.

Validation: VALIDATED on 2027-01-01. Fires on the vulnerable build: yes. Silent on the fixed build: yes.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
export LAB_KEY="choose-a-value"
export LAB_PASS="choose-a-value"
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t oneday-ghsa-mr6h-vuln --build-arg TIMBER_VERSION=2.1.0 docker
docker run -d --name db --network lab --env "MARIADB_ROOT_PASSWORD=${LAB_PASS}" --env MARIADB_DATABASE=wordpress --env MARIADB_USER=wordpress --env "MARIADB_PASSWORD=${LAB_PASS}" mariadb:11.8.10
docker run -d --name app --network lab -p 127.0.0.1:8080:80 --env WORDPRESS_DB_HOST=db --env WORDPRESS_DB_USER=wordpress --env "WORDPRESS_DB_PASSWORD=${LAB_PASS}" --env WORDPRESS_DB_NAME=wordpress --env "LAB_PASS=${LAB_PASS}" --env "LAB_KEY=${LAB_KEY}" oneday-ghsa-mr6h-vuln
docker exec app php /var/www/html/oneday-setup.php
```

**Fixed / control side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t oneday-ghsa-mr6h-fixed --build-arg TIMBER_VERSION=2.5.3 docker
docker run -d --name db --network lab --env "MARIADB_ROOT_PASSWORD=${LAB_PASS}" --env MARIADB_DATABASE=wordpress --env MARIADB_USER=wordpress --env "MARIADB_PASSWORD=${LAB_PASS}" mariadb:11.8.10
docker run -d --name app --network lab -p 127.0.0.1:8080:80 --env WORDPRESS_DB_HOST=db --env WORDPRESS_DB_USER=wordpress --env "WORDPRESS_DB_PASSWORD=${LAB_PASS}" --env WORDPRESS_DB_NAME=wordpress --env "LAB_PASS=${LAB_PASS}" --env "LAB_KEY=${LAB_KEY}" oneday-ghsa-mr6h-fixed
docker exec app php /var/www/html/oneday-setup.php
```

Services may need a while to start: repeat a failing `docker exec` until it succeeds.

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/timber/timber/security/advisories/GHSA-mr6h-x8mx-qr45
- https://github.com/timber/timber/commit/2d109245f610bc13e0f93e23ea130dd70ba8d349
