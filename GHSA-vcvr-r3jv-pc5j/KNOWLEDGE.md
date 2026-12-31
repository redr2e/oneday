# CVE-2026-94545 / GHSA-vcvr-r3jv-pc5j — Next.js `next/og` ImageResponse SVG injection to RCE

## Summary

Next.js `16.2.0` through `16.3.5` render the Node.js `ImageResponse`
implementation (`next/og`) with a bundled satori (`0.25.0`). Satori serialises
inline `<svg>` nodes with string concatenation and does not escape text or
attribute values (CWE-116; upstream satori GHSA-wx4j-mvgx-mqwp, fixed in
satori `0.33.5`).

An application that puts attacker-controlled data into SVG content, attributes
or styles — for example the advisory's own pattern:

```tsx
const value = new URL(request.url).searchParams.get('value') ?? ''
return new ImageResponse(
  <svg width="1200" height="630"><title>{value}</title></svg>
)
```

lets a request close the `<title>` element and inject arbitrary SVG markup into
the document that is then rasterised. On the Node runtime the rasteriser is
`sharp` (libvips → librsvg → libxml2), and a crafted XInclude/DTD payload
corrupts that native parser and pivots into a ROP chain that calls `execve` in
the Next.js server process. The Edge `ImageResponse` uses the sandboxed resvg
wasm renderer and is not affected.

## Root cause

`satori@0.25.0`:

- `src/handler/preprocess.ts::translateSVGNodeToSVGString`
  - `if (typeof node !== 'object') return String(node)` — raw text
  - `` ` ${ATTRIBUTE_MAPPING[k] || k}="${_v}"` `` — raw attributes and styles
- `src/utils.ts::buildXMLString` — `` attrString += ` ${k}="${_v}"` ``
- `SVGNodeToImage` percent-encodes the embedded SVG data URL with
  `/[\r\n%#()<>?[\\\]^`{|}"']/g` — `&` is missing, so entity references survive
  into the outer SVG parse.

Fixed in `satori@0.33.5` (commit `26a52affc031216fee5882b6e965c8dbc7ac1782`):
`escapeXMLAttribute` / `escapeXMLText` (escape-html), XML name validation, `&`
added to the data-URL encoding set, `_`-prefixed style properties rejected.
Next.js `16.3.6` (commit `868fad38690d72088868f299fa2bef339b26838e`) patches
`@vercel/og@0.11.1` the same way.

## Exploit chain

1. `POST /api/og` with a body that starts `</title>` and injects an
   `<xi:include>` whose `href` is a `data:image/svg+xml,...` document.
2. That document contains a DTD entity (`&active;`) that expands to a long
   padding, a second `xi:include` (base64 data URL) and an SVG `<path>`.
3. The `<path>` coordinates are decimal renderings of `f64` bit patterns that
   form a ROP chain (`pop rdi`, `pop rax`, `stosq`, `execve@plt`), targeting the
   non-PIE official Node.js v24.20.0 linux-x64 binary.
4. librsvg processes XInclude and DTD entities; the nested expansion corrupts
   the native parser and the chain calls
   `execve("/bin/sh", ["/bin/sh", "-c", command], 0)`.
5. `execve` replaces the Node process, so the exploit request gets no HTTP
   response. The command used here starts a small HTTP echo server that answers
   every request with the URL it received (65 bytes; the ROP layout holds 71):

   ```
   node -e "require('http').Server((q,s)=>s.end(q.url)).listen(3e3)"
   ```

   Asking the target for a random per-run path and reading that path back proves
   code execution.

Requirements for the published ROP offsets: official Node.js v24.20.0 linux-x64
(non-PIE), `sharp@0.35.4` with libvips 8.18.6, librsvg 2.62.91 and libxml2
2.15.3. Other builds need re-derived gadget addresses; the injection primitive
itself (step 1–2) is version-independent within the affected ranges.

## Proof of concept

`poc.py` (standard-library Python 3.12):

```
python3 -I poc.py <host> <port>
```

It sends the payload to `/api/og` and then polls `GET /<nonce>` with a random
per-run 12-hex-character nonce, requiring the body to be exactly `/<nonce>`. It
prints `ONEDAY-PROOF: remote code execution confirmed ... nonce <nonce>` and
exits 0 when the target reflects the nonce, exits 1 when the target stays a
normal application, and exits 2 when the check could not be completed.

Because `execve` replaces the Node process, the target stays in the exploited
state. If a previous exploit request already replaced the application, the
pre-flight `GET /api/og?value=hello` is answered with the request URL instead of
a PNG; `poc.py` detects that state and still verifies the echo server with a
fresh nonce, so the script is safe to run more than once against one target.

Injection-only control (no RCE): the payload
`</title><rect x="50" y="250" width="500" height="150" fill="red"/><title>`
renders a 500×150 red rectangle into the returned PNG on a vulnerable build
(75,000 `#FF0000` pixels) and nothing on a fixed build (0 red pixels).

## Nuclei template

`GHSA-vcvr-r3jv-pc5j.yaml` sends the exploit payload in block 1 (`POST /api/og?{{randstr}}`)
and then probes `GET /{{randstr}}` in repeated blocks. `execve` needs ~20–25 ms
to start the echo server, and nuclei with `-retries 0` aborts a request sequence
on the first transport error, but it continues with the next `http` block — so
the probe blocks cover the startup window. The matcher is
`status_code == 200 && contains(body, '{{randstr}}')`: the value probed and the
value matched are the same random per-run string, so a patched build (404 for
the probe path) cannot match. The template is idempotent — it also matches when
the target has already been replaced by the echo server.

- Next.js 16.3.3 + Node v24.20.0 + sharp 0.35.4: `MATCH`
- Next.js 16.3.6 + Node v24.20.0 + sharp 0.35.4: `NO MATCH`

The template ends with a fallback block that only proves the markup injection
itself (a `feTurbulence` payload makes the vulnerable rasteriser return a
~2.3 MB PNG; the fixed build escapes it and returns ~15 KB). It fires on
affected builds whose native stack does not match the ROP offsets.

Side effect: the target's Node process is replaced by the echo server, so the
Next.js application stops serving until the container is restarted. The command
does not write files, open outbound connections or persist anything.

## Notes on the SVG consumer

- librsvg (sharp 0.35.4) processes `xi:include` and internal DTD entities, and
  accepts `data:` URLs. It refused `http(s)` URLs in testing, so no SSRF was
  observed; `file:` URLs were accepted by the URL policy but not explored.
- Without `sharp` (or on the Edge runtime) the image is rendered by the
  sandboxed resvg wasm renderer, which removes the native-parser RCE path; the
  markup injection itself still occurs.

## References

- GHSA-vcvr-r3jv-pc5j — https://github.com/vercel/next.js/security/advisories/GHSA-vcvr-r3jv-pc5j
- GHSA-wx4j-mvgx-mqwp — https://github.com/vercel/satori/security/advisories/GHSA-wx4j-mvgx-mqwp
- Next.js fix — https://github.com/vercel/next.js/commit/868fad38690d72088868f299fa2bef339b26838e
- satori fix — https://github.com/vercel/satori/commit/26a52affc031216fee5882b6e965c8dbc7ac1782
- CVE-2026-94545 — https://www.cve.org/CVERecord?id=CVE-2026-94545
- Public RCE PoC (payload construction adapted from it) —
  https://github.com/EQSTLab/CVE-2026-94545
- Public injection-only validation lab —
  https://github.com/Hassham1/CVE-2026-94545-nextjs-og-poc
