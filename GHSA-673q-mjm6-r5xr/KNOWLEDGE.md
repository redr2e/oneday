# Next.js `use cache` typed-array Flight framing desync → unauthenticated Server Action invocation (RCE)

**GHSA-673q-mjm6-r5xr** (vercel/next.js) · **CVE-2026-126187** (React Server Components advisory GHSA-xqc2-xf4c-x3h3) · CWE-502 · CVSS v4.0 9.5

## Summary

Next.js 16.0.0 – 16.4.0 with the App Router and Cache Components (`use cache`) bundles a
React Server Components runtime whose Flight serializer mis-frames multiple typed-array
views that share one `ArrayBuffer`. A `use cache` function that returns such views stores
a cached Flight stream in which the second view is written with its length header but no
payload. When the stream is decoded again, the parser consumes the declared length from
whatever follows — including caller-supplied bytes — and resumes parsing there.

An attacker who can influence any value returned alongside those views can place forged
Flight protocol rows at the resume offset. Those rows turn the cached value into a
thenable whose `then` property is a real Server Action; when the page awaits the cached
value, React calls it with the attacker's bound arguments. The Server Action runs with
attacker-chosen arguments even though the request is an ordinary page GET with no
`Next-Action` header, no `Origin` check and no user interaction.

## Affected versions

| Package | Affected | Fixed |
|---|---|---|
| `next` | 16.0.0 – 16.4.0 | 16.4.1 |
| `react-server-dom-webpack`, `-turbopack`, `-parcel` | 19.0.0–19.0.8, 19.1.0–19.1.9, 19.2.0–19.2.8, 19.3.0 | 19.0.9, 19.1.10, 19.2.9, 19.3.1 |

Fix commit in Next.js: `a4cea6aec5da89d116b8960e113189cf51745d2f`
("[lts-active][react] Improve Server Component transport protocol (#193)").

## Preconditions

The application must have:

1. Next.js 16.0.0 – 16.4.0 with `cacheComponents: true` (the `"use cache"` directive).
2. A `use cache` function that returns **multiple typed arrays sharing one ArrayBuffer**
   (partial views, each large enough — over 4096 bytes — that the serializer writes the
   first view directly to the byte stream instead of copying it), together with a value
   an attacker can influence.
3. A Server Action reachable from a page that resolves the cached value. The action id
   is not a secret: Next.js ships it to the browser (`$ACTION_ID_<hex>` hidden form field
   for `<form action={action}>`, or `createServerReference("<id>", …)` in a client chunk).

The CVSS `AT:P` (attack requirements present) reflects precondition 2: the pattern is
rare, but when it exists the bug is reachable pre-authentication from a single GET.

## Root cause

Flight binary rows are length-declared: `<id>:<tag><hexlen>,<raw bytes>`. For typed
arrays, `emitTypedArrayChunk` wrapped the application's buffer in a new `Uint8Array` view
and queued it for the response byte stream (`renderToReadableStream` / `prerender` in the
`Cache` environment). Enqueueing a chunk into a byte `ReadableStream` transfers
(detaches) its `ArrayBuffer`.

With two views over one buffer:

1. the first view is written directly and detaches the shared buffer;
2. the second view now reports `byteLength === 0`, so the old `writeChunk`
   (`0 !== chunk.byteLength && …`) silently writes no payload — but its header, with the
   original length, was already emitted.

The cache entry is stored in that state. When Next.js reads it back with
`createFromReadableStream` (the client decoder running server-side in the `Cache`
environment, `use-cache-wrapper.ts`), the decoder:

- reads the declared byte count for the second view from the bytes that follow (the
  attacker-influenced value's row header plus the start of its bytes);
- resumes line-based Flight parsing at the attacker-chosen offset inside that value.

The fix in 19.3.1 / Next.js 16.4.1 copies partial views (`view.slice()` when the view
does not cover its whole buffer, or the buffer is resizable) and makes `writeChunk` throw
on a detached buffer, so every emitted row owns its own `ArrayBuffer`.

## Exploit chain

With the cached value shaped as `{ block0, block1, annotation }` (block0/block1 = two 8 KB
views over one 16 KB buffer; annotation = caller-supplied bytes), the decoder consumes
`8192 - len("4:o<hexlen>,")` bytes of the annotation row and then parses from offset
`8192 - len(header)` inside the annotation blob. Because the blob length determines the
header length, the offset is a small fixed point (`8184` when the blob is 4 hex digits
long).

Forged rows placed at that offset:

```
6:["<command>"]                          bound Server Action arguments
5:{"id":"<action id>","bound":"$@6"}     a real Server Action reference
4:{"then":"$h5"}                         the cached value becomes a thenable
```

The page does `await blocks.annotation`. React loads `$h5` as a server reference bound to
the arguments in chunk 6, and because the model object has a `then` key, the promise
machinery calls it: `then(resolve, reject)` → the bound Server Action executes with the
attacker's argument first.

The 16.4.1 fix also hardens the decoder: `loadServerReference` returns `null` when the key
is `then` (and when `id` is not a string), and `createModel` nulls a function-valued `then`.

## Proof of exploitation

The PoC (`poc.py`) and the nuclei template run a harmless command through the invoked
Server Action — `id; echo ONEDAY-<random>` in the PoC, `echo <randstr>` in the template —
and require the random marker in the rendered response.

- The marker is only present **base64-encoded inside the request's `annotation` query
  parameter**, never in plaintext in the request.
- On a vulnerable build the invoked action returns the command output and the marker
  appears in the rendered `<pre>` JSON.
- On the fixed build the annotation stays an opaque `Uint8Array(N)`; the forged rows are
  never parsed and the marker never appears.

Differential observed:

| Build | `GET /api/payload` (cached lookup with empty input) | Exploit request |
|---|---|---|
| next 16.3.3 / react 19.3.0 | `500 {"ok":false,"error":"Connection closed."}` | action output returned; marker present |
| next 16.4.1 / react 19.3.1 | `200 {"ok":true,"block0":8192,"block1":8192,...}` | `annotation: "Uint8Array(8308)"`; no marker |

## Files

- `poc.py` — standard-library Python 3.12 PoC, `python3 -I poc.py <host> <port>`.
  Discovers the Server Action id from the page HTML (falling back to client JS chunks),
  builds the fixed-point annotation blob, sends one GET, and exits 0 with
  `ONEDAY-PROOF: …` only when the marker comes back from the invoked action. Exits 1 when
  the annotation stays opaque (fixed build) and 2 on unexpected failures.
  `POC_PATH` overrides the page path (default `/`).
- `GHSA-673q-mjm6-r5xr.yaml` — nuclei v3 template. Request 1 extracts `$ACTION_ID_<hex>`; request 2
  sends the forged annotation blob built with nuclei DSL (`repeat`, `concat`, `base64`,
  `url_encode`, a `{{randstr}}` marker bound in `variables`). Matchers: HTTP 200 **and**
  the random marker in the body.

## Detection

- A page request carrying a very long `?annotation=` (or equivalent) base64 parameter
  (~11 KB for an 8 KB view), with no `Next-Action` header.
- A Server Action executing with arguments the UI never sends.
- Runtime fingerprint: the fixed `react-server-dom-*` builds contain `getBackingBlob` and
  the `Cannot transport a detached buffer` error; vulnerable builds do not.

## Remediation

- Upgrade Next.js to **16.4.1** or later (or the RSC packages to 19.0.9 / 19.1.10 /
  19.2.9 / 19.3.1).
- Interim: do not return multiple views over one `ArrayBuffer` from `use cache`
  functions — copy each view (`view.slice()`) or return separate buffers.
- Do not rely on UI-only restrictions for Server Actions: authorize inside every action
  (the vulnerability turns a public action id into an invocation primitive).

## References

- Next.js advisory: https://github.com/vercel/next.js/security/advisories/GHSA-673q-mjm6-r5xr
- React advisory: https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3
- Fix commit: https://github.com/vercel/next.js/commit/a4cea6aec5da89d116b8960e113189cf51745d2f
- Release: https://github.com/vercel/next.js/releases/tag/v16.4.1
- Public PoC: https://github.com/briskets/CVE-2026-126187-poc
