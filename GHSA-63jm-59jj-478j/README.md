# GHSA-63jm-59jj-478j: oauth2-proxy: unauthenticated authentication bypass via inconsistent skip-auth path interpretation

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: oauth2-proxy
- Vendor: oauth2-proxy
- Source: https://github.com/oauth2-proxy/oauth2-proxy
- Affected: 7.5.1 - 7.15.4
- Fixed: 7.15.5
- Tested, vulnerable: 7.15.4
- Tested, fixed: 7.15.5

## The bug

oauth2-proxy before v7.15.5 evaluates --skip-auth-regex / --skip-auth-route
exemptions against a decoded request path (url.Parse) that is interpreted
differently by the component that finally routes the request. A path such as
/public/%2e%2e/ matches a public-route exemption (^/public) while the
downstream server resolves the dot segments and serves the protected
resource at /.  This template sends a baseline request to the protected
path (expected to require authentication) and then the same resource
reached through the crafted public-prefixed path. A match means the
unauthenticated crafted request returned the protected content.

Tune the variables for the deployment under test: public_prefix is the
exempted public path prefix, protected_path is the protected resource to
reach, and marker is a string that only appears in the protected content.

- Class: Authentication bypass (incorrect behavior order: validate before canonicalize) (CWE-180)
- CVSS: 9.1 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`

## What an attacker can do with it

An unauthenticated attacker reaches a protected resource that should require an OAuth login, because the public-route exemption is evaluated against a decoded path while the downstream server routes on a differently normalized one. Confidential data or protected actions behind the proxy become reachable without credentials.

- reach a path-protected upstream resource without any session cookie or credential
- turn any configured public-route exemption (--skip-auth-regex / --skip-auth-route) into a bypass of sibling protected paths
- choose which protected path to reach by appending it to the exempted prefix, e.g. /public/%2e%2e/<protected>

### Taking it further

With the bypass confirmed, an attacker enumerates protected paths behind the same proxy (/public/%2e%2e/<path>) and reads or invokes them with the proxy's own trust: any header-injected identity (X-Forwarded-User/X-Forwarded-Email in external-auth setups) would still be empty, so the impact is whatever the upstream serves to an anonymous client. Reaching admin-only write endpoints, or chaining to a second bug inside the upstream application, was not tested. The same primitive also applies with --skip-auth-route and, per the advisory, with matrix parameters (/public/..;/protected) against servlet-style downstreams, which was not tested here.

## Preconditions

- Account on the target needed: no
- oauth2-proxy between 7.5.1 and 7.15.4
- at least one path-based authentication exemption configured (--skip-auth-regex or --skip-auth-route), e.g. ^/public
- direct proxying with upstreamConfig.proxyRawPath: true and a downstream that resolves dot segments (nginx), or an external-auth integration that forwards the original URI
- network access to the oauth2-proxy HTTP port

## Run the PoC

```sh
nuclei -t GHSA-63jm-59jj-478j.yaml -u http://<host>:<port>
python3 poc.py <host> <port>
```

Variables of `GHSA-63jm-59jj-478j.yaml` (set with `-var name=value`): `public_prefix` (default `public`), `protected_path` (default `/`), `marker` (default `Welcome to nginx!`).

### What proves it

poc.py prints ONEDAY-PROOF only when the unauthenticated request to /public/%2e%2e/ returns HTTP 200 with the protected page's marker (default 'Welcome to nginx!') and is not the oauth2-proxy sign-in page, while the direct request to the same protected path returns a non-200 (HTTP 403 sign-in page). Nothing else produces that: on v7.15.5 the identical request is refused with HTTP 403, the exempted prefix itself (/public/index.html) returns 404, and a plain nginx without oauth2-proxy in front answers 200 to the baseline as well, which fails the check.

Validation: VALIDATED on 2026-12-31. Fires on the vulnerable build: yes. Silent on the fixed build: yes.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
export LAB_KEY="choose-a-value"
export LAB_PASS="choose-a-value"
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:4180/`):

```sh
docker run -d --name upstream --network lab -p 127.0.0.1:8080:80 docker.io/library/nginx:1.27-alpine
docker run -d --name proxy --network lab -p 127.0.0.1:4180:4180 --env 'OAUTH2_PROXY_EMAIL_DOMAINS=*' --env OAUTH2_PROXY_COOKIE_SECURE=false --env 'OAUTH2_PROXY_SKIP_AUTH_REGEX=^/public' --entrypoint /bin/sh quay.io/oauth2-proxy/oauth2-proxy:v7.15.4-alpine -c 'S="$(printf '"'"'%-32s'"'"' "$1" | cut -c1-32 | tr '"'"' '"'"' '"'"'X'"'"')"; export OAUTH2_PROXY_COOKIE_SECRET="$S"; printf '"'"'%s'"'"' "$1" > /tmp/client_secret; CID="$(printf '"'"'%s'"'"' "$2" | tr -cd '"'"'A-Za-z0-9'"'"')"; cat > /tmp/alpha.yaml <<EOF
server:
  bindAddress: 0.0.0.0:4180
providers:
  - id: poc
    provider: google
    clientID: $CID
    clientSecretFile: /tmp/client_secret
upstreamConfig:
  proxyRawPath: true
  upstreams:
    - id: upstream
      path: /
      uri: http://upstream:80
EOF
exec /bin/oauth2-proxy --alpha-config=/tmp/alpha.yaml' sh "${LAB_PASS}" "${LAB_KEY}"
```

**Fixed / control side** (target `http://127.0.0.1:4180/`):

```sh
docker run -d --name upstreamfix --network lab -p 127.0.0.1:8080:80 docker.io/library/nginx:1.27-alpine
docker run -d --name proxyfix --network lab -p 127.0.0.1:4180:4180 --env 'OAUTH2_PROXY_EMAIL_DOMAINS=*' --env OAUTH2_PROXY_COOKIE_SECURE=false --env 'OAUTH2_PROXY_SKIP_AUTH_REGEX=^/public' --entrypoint /bin/sh quay.io/oauth2-proxy/oauth2-proxy:v7.15.5-alpine -c 'S="$(printf '"'"'%-32s'"'"' "$1" | cut -c1-32 | tr '"'"' '"'"' '"'"'X'"'"')"; export OAUTH2_PROXY_COOKIE_SECRET="$S"; printf '"'"'%s'"'"' "$1" > /tmp/client_secret; CID="$(printf '"'"'%s'"'"' "$2" | tr -cd '"'"'A-Za-z0-9'"'"')"; cat > /tmp/alpha.yaml <<EOF
server:
  bindAddress: 0.0.0.0:4180
providers:
  - id: poc
    provider: google
    clientID: $CID
    clientSecretFile: /tmp/client_secret
upstreamConfig:
  proxyRawPath: true
  upstreams:
    - id: upstream
      path: /
      uri: http://upstreamfix:80
EOF
exec /bin/oauth2-proxy --alpha-config=/tmp/alpha.yaml' sh "${LAB_PASS}" "${LAB_KEY}"
```

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/oauth2-proxy/oauth2-proxy/security/advisories/GHSA-63jm-59jj-478j
- https://github.com/oauth2-proxy/oauth2-proxy/releases/tag/v7.15.5
