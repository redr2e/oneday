# oauth2-proxy skip-auth path bypass (GHSA-63jm-59jj-478j / CVE-2026-162896)

## Summary

oauth2-proxy versions 7.5.1 through 7.15.4 evaluate path-based authentication
exemptions (`--skip-auth-regex`, `--skip-auth-route`) against a *decoded* request
path, while the component that finally routes the request may interpret that path
differently. A path such as `/public/%2e%2e/protected` matches a public-prefix
exemption (`^/public`) but resolves downstream to `/protected`.

Fixed in **v7.15.5**: `GetRequestPath()` now parses with `url.ParseRequestURI` and
refuses to grant an exemption for paths containing dot segments, repeated slashes
(including a leading `//`), `;`, `\`, `#`, `?`, or control characters (also in
percent-encoded form).

## Root cause (v7.15.4)

`pkg/requests/util/util.go`:

```go
func GetRequestPath(req *http.Request) string {
    uri := stripRequestFragment(GetRequestURI(req))
    if parsedURL, err := url.Parse(uri); err == nil {
        return stripRequestFragment(parsedURL.Path)   // %2e%2e decoded to "..", leading // becomes an authority
    }
    return stripRequestQuery(uri)
}
```

`isAllowedPath()` matches the configured regex against that value. The upstream
request, however, is built from the untouched client target
(`pkg/upstream/http.go`, `setProxyRewrite()` sets `proxyReq.Out.URL.Opaque =
proxyReq.In.RequestURI`).

With the alpha option `upstreamConfig.proxyRawPath: true`, `pkg/upstream/proxy.go`
enables `mux.UseEncodedPath()`, so the router cleans the *escaped* path
(`/public/%2e%2e/`), which `path.Clean` does not change, and no redirect is issued.
A downstream that resolves dot segments (nginx) then serves `/`.

Without `proxyRawPath`, the raw dot-segment form is redirected by the router
(`301 Location: /`), which is why the percent-encoded form matters.

## Affected configurations

| Path shape | Exemption example | Needs |
| --- | --- | --- |
| `/public/%2e%2e/protected` | `--skip-auth-regex=^/public` | direct proxying with `proxyRawPath: true` + downstream resolving dot segments, or an external-auth integration that forwards the original URI |
| `//protected/public` | exact `^/public$` | downstream routing that keeps the first component in the path |
| `/public/..;/protected` | `--skip-auth-regex=^/public` | a servlet-style downstream that strips `;matrix` parameters (works with default `proxyRawPath`) |

Deployments without path-based exemptions are not affected.

## Detection

`GHSA-63jm-59jj-478j.yaml` sends a baseline request to the protected path and the same
resource through the crafted public-prefixed path, and requires:

- baseline status != 200 (the resource is protected),
- crafted status == 200,
- the protected page marker present in the crafted response,
- the oauth2-proxy sign-in page absent.

Tune with `-var public_prefix=... -var protected_path=... -var marker=...`.

`poc.py` (`python3 -I poc.py <host> <port>`) performs the same two requests and
prints `ONEDAY-PROOF: ...` when the bypass succeeds. Settings:
`POC_PUBLIC_PREFIX`, `POC_PROTECTED_PATH`, `POC_MARKER`, `POC_TIMEOUT`.
Exit 0 = vulnerable, 1 = not vulnerable, 2 = check could not be completed.

## Reference lab

nginx (stock image) behind oauth2-proxy with `--skip-auth-regex=^/public`,
`upstreamConfig.proxyRawPath: true` and the upstream at `/`. Baseline `GET /`
returns the 403 sign-in page; `GET /public/%2e%2e/` returns nginx's 200 welcome
page on v7.15.4 and the 403 sign-in page on v7.15.5.

## Notes

- The default (distroless) oauth2-proxy images have no shell; the `-alpine` tags do.
- With `--alpha-config`, only core flags are parsed: providers and
  `server.bindAddress` must be declared in the YAML (`--provider`, `--client-id`,
  `--http-address` are ignored and a missing bind address makes the process exit 0
  without listening).
- nuclei ORs the entries of a single `dsl` matcher; combine conditions with `&&`.
