# GHSA-rp3j-7vhc-xj59: Timber: ImageHelper::sideload_image() stores non-image files, allowing stored XSS

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: Timber
- Vendor: Timber
- Source: https://github.com/timber/timber
- Affected: <= 2.5.2 (tested 2.1.0)
- Fixed: 2.5.3
- Tested, vulnerable: 2.1.0
- Tested, fixed: 2.5.3

## The bug

Timber <= 2.5.2 derives the extension of a sideloaded external file from the URL path
and stores the downloaded bytes through wp_upload_bits() without checking that the
content is an image. On a default single-site WordPress installation an Editor or
Administrator holds unfiltered_html, so a theme that passes a user-controlled URL into
a Timber Twig image filter (for example `{{ hero_url|resize(400) }}`) writes a remote
.html file to /wp-content/uploads/external/<md5(url)>.html. That file is then served
same-origin as text/html, so its script runs with the viewer's session (stored XSS).
This template logs in as an Editor, feeds a remote HTML payload through the theme's
resize filter and fetches the predictable sideloaded file. It needs a theme that
passes a request-controlled URL to Timber's image filters: set `hero_param` to that
parameter and `payload_url` to a .html file on a host you control whose body contains
the `marker` string. Side effect: the exploit writes that file into the target's
wp-content/uploads/external/ directory.

- Class: Unrestricted file upload leading to stored XSS (CWE-79, CWE-434)
- CVSS: 4.4 `CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N`

## What an attacker can do with it

Where a theme passes a user-controlled external URL into Timber's image sideloading (ImageHelper::sideload_image(), ExternalImage or a Twig image filter such as |resize), an Editor or Administrator session writes a remote .html file into wp-content/uploads/external/<md5(url)>.html. The file is served same-origin as text/html, so its script runs with the session of anyone who opens the predictable URL (stored XSS).

- write attacker-supplied bytes into wp-content/uploads/external/ with an attacker-chosen extension that the viewing user may upload (.html/.js for Editors and Administrators on default single-site WordPress)
- predict the stored file name (md5 of the URL) and make the rendered page print the sideloaded URL
- for anonymous visitors and Authors, still store non-image allowed extensions such as .txt and arbitrary bytes under an image extension

### Taking it further

Where a lower-privileged user (Author) controls the URL, the Author can plant the .html payload when an Editor or Administrator first renders or previews the page, then lure that user to the uploaded URL; same-origin script execution in an Editor/Administrator session can be taken further to plugin/theme editing or user creation. Not tested here: the Author-to-Editor flow, .js payloads, and the post-XSS privilege escalation.

## Preconditions

- Account on the target needed: yes
- a theme that passes a user-controlled external URL to Timber\ImageHelper::sideload_image(), Timber\ExternalImage or a Twig image filter (for example {{ post.meta('hero_url')|resize(400) }})
- default single-site WordPress where DISALLOW_UNFILTERED_HTML is not defined, so Editors and Administrators hold unfiltered_html
- a WordPress account with the Editor or Administrator role
- network access to the WordPress site

## Run the PoC

**Intrusive:** it changes state on the target. Read the template first.

```sh
nuclei -t GHSA-rp3j-7vhc-xj59.yaml -u http://<host>:<port> -var password=<password>
python3 poc.py <host> <port>
```

Variables of `GHSA-rp3j-7vhc-xj59.yaml` (set with `-var name=value`): `username` (default `editor`), `hero_param` (default `hero_url`), `payload_url` (default `http://payload:8080/payload.html`), `marker` (default `TIMBER_SIDELOAD_XSS_PROOF_7f3a9c`).

### What proves it

poc.py logs in as the Editor, requests /?hero_url=http://payload:8080/payload.html so the theme's resize filter sideloads it, then fetches /wp-content/uploads/external/<md5(url)>.html. HTTP 200, Content-Type text/html and the payload marker TIMBER_SIDELOAD_XSS_PROOF_7f3a9c in the body prove that the non-image file was written under the webroot and is served as HTML. On Timber 2.5.3 the same request returns 404 and no file is created, so nothing else can produce that output.

Validation: VALIDATED on 2027-01-01. Fires on the vulnerable build: no. Silent on the fixed build: not tested.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
export LAB_KEY="choose-a-value"
export LAB_PASS="choose-a-value"
git clone https://github.com/timber/timber src && git -C src checkout -q d353d1912a1a051f47ba2d3f2e3ae1af1e5bed53
git clone https://github.com/timber/timber timber-253 && git -C timber-253 checkout -q 07f550c3a7072c5626ecd59dd0463c17d37c493c
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t timber-lab-210 src
docker run -d --name db --network lab --env "MARIADB_ROOT_PASSWORD=${LAB_PASS}" --env MARIADB_DATABASE=wordpress --env MARIADB_USER=wordpress --env "MARIADB_PASSWORD=${LAB_PASS}" mariadb:10.11.20
docker run -d --name payload --network lab python:3.12-alpine python3 -m http.server 8080 --directory /tmp
docker cp payload.html payload:/tmp/payload.html
docker run -d --name wp --network lab -p 127.0.0.1:8080:80 --env WORDPRESS_DB_HOST=db:3306 --env WORDPRESS_DB_NAME=wordpress --env WORDPRESS_DB_USER=wordpress --env "WORDPRESS_DB_PASSWORD=${LAB_PASS}" timber-lab-210
docker exec wp php /usr/local/bin/timber-lab-setup.php "${LAB_KEY}"
```

**Fixed / control side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t timber-lab-253 timber-253
docker run -d --name db --network lab --env "MARIADB_ROOT_PASSWORD=${LAB_PASS}" --env MARIADB_DATABASE=wordpress --env MARIADB_USER=wordpress --env "MARIADB_PASSWORD=${LAB_PASS}" mariadb:10.11.20
docker run -d --name payload --network lab python:3.12-alpine python3 -m http.server 8080 --directory /tmp
docker cp payload.html payload:/tmp/payload.html
docker run -d --name wp --network lab -p 127.0.0.1:8080:80 --env WORDPRESS_DB_HOST=db:3306 --env WORDPRESS_DB_NAME=wordpress --env WORDPRESS_DB_USER=wordpress --env "WORDPRESS_DB_PASSWORD=${LAB_PASS}" timber-lab-253
docker exec wp php /usr/local/bin/timber-lab-setup.php "${LAB_KEY}"
```

Services may need a while to start: repeat a failing `docker exec` until it succeeds.

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/timber/timber/security/advisories/GHSA-rp3j-7vhc-xj59
- https://github.com/timber/timber/commit/f8c7b1458b6a627b26f2d2fe83c059e6936c75a2
- https://github.com/timber/timber/commit/48246afe9624f828fd553a817f6d4b1fe3f36fa0
