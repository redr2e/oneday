# GHSA-2464-fhr4-w9xw — Next.js Image Optimization → librsvg use-after-free

## Summary

`GHSA-2464-fhr4-w9xw` is not a bug in Next.js's own code: the fix commits only bump
the optional dependency `sharp`. Next.js's Image Optimization API (`/_next/image`)
hands the upstream image buffer to `sharp` → libvips → **librsvg** whenever the
detected type is not in `BYPASS_TYPES`. Next.js detects that type from the first
bytes of the file, and its AVIF signature check treats bytes 0–3 as wildcards, so an
SVG document that begins with the XML comment `<!--ftypavif-->` is classified
`image/avif` — not `image/svg*`, so `images.dangerouslyAllowSVG` is never consulted
and the stock configuration is enough — and is passed to sharp/libvips, which then
load it with librsvg. librsvg < 2.63.2 (RUSTSEC-2026-0305 / CVE-2026-96889) frees an
`xmlEntity` that libxml2 is still using when an XInclude'd document redeclares an
entity name that already exists ("VectorFreed"). That use-after-free is reachable
unauthenticated from a single HTTP request; on glibc Linux it has been shown to
lead to command execution. The black-box proof is a differential: on a vulnerable
build the decode aborts and the optimizer's catch-all returns the *upstream* buffer,
so the response is `200 image/avif` whose body is the raw payload SVG, while a fixed
build rasterizes it to `200 image/jpeg`.

## Package

| | |
|---|---|
| Ecosystem | npm |
| Vulnerable package (task target) | `next` (vercel/next.js) |
| Affected versions | `>= 10.0.0 <= 15.5.27` and `> 16.0.0 <= 16.4.0` (range quoted by the reporter; advisory fix releases are **15.5.28** and **16.4.1**) |
| Fixed versions | `next` **15.5.28** / **16.4.1** |
| Fix commits | `5e3b687b5edb868b064bdc058d768a7021e7f6ad` (lts-maintenance, `^0.34.3 \|\| ^0.35.4` → `^0.34.3 \|\| ^0.35.5`), `9571ec899f063df6533351bec390ccb2cc0af6a3` (lts-active, `^0.35.4` → `^0.35.5`) — both touch only `packages/next/package.json` and `pnpm-lock.yaml` |
| Real vulnerable component | `librsvg` inside the prebuilt `@img/sharp-libvips-*` binary that `sharp` installs |
| Fixed sharp | `sharp >= 0.35.5` (`@img/sharp-libvips-* >= 1.3.4`, librsvg 2.63.2) |
| Upstream advisories | RUSTSEC-2026-0305, CVE-2026-96889, GHSA-cpvr-w4j5-2mpg (librsvg); sharp `< 0.35.5` |

Version → bundled librsvg (from `versions.json` inside each `@img/sharp-libvips-linux-x64` tarball):

| sharp | `@img/sharp-libvips-*` | libvips | librsvg | verdict |
|---|---|---|---|---|
| 0.34.5 (what `next@15.5.21` installs, specifier `^0.34.3`) | 1.2.4 | 8.17.3 | 2.61.2 | **vulnerable** (patched branch starts at 2.61.5) |
| 0.35.3 / 0.35.4 (`next@15.5.24`–`15.5.27`, `^0.34.3 \|\| ^0.35.x`) | 1.3.3 | 8.18.6 | 2.62.91 | **vulnerable** (patched branch `>=2.62.4, <2.62.90`) |
| 0.35.5 (`next@15.5.28`, `16.4.1`) | 1.3.4 | 8.18.7 | 2.63.2 | fixed |

`next@16.0.0`–`16.3.x` install `sharp ^0.34.4` → 0.34.5 → librsvg 2.61.2 (vulnerable);
`next@16.4.0` installs `sharp ^0.35.4` → 0.35.4 → librsvg 2.62.91 (vulnerable).

## Sink

HTTP surface: `GET /_next/image?url=<path-or-allowed-remote-url>&w=<width>&q=<quality>`
(unauthenticated; enabled by default whenever image optimization is on).

Next.js internal call chain (`packages/next/src/server/image-optimizer.ts`, read at
tag `v15.5.21`):

```ts
const BYPASS_TYPES = [SVG, ICO, ICNS, BMP, JXL, HEIC]

const upstreamType = await detectContentType(upstreamBuffer)      // magic bytes
if (upstreamType.startsWith('image/svg') && !images.dangerouslyAllowSVG) throw 400
if (BYPASS_TYPES.includes(upstreamType)) return upstreamBuffer    // sharp never runs
...
await optimizeImage({ buffer: upstreamBuffer, contentType, quality, width, ... })
```

The vulnerable sink itself is the sharp constructor on the attacker's buffer:

```ts
// optimizeImage()
const transformer = sharp(buffer, { limitInputPixels, sequentialRead })
  .timeout({ seconds: 7 })
  .rotate()
  .resize(width, undefined, { withoutEnlargement: true })
  .jpeg({ quality, mozjpeg: true })
const optimizedBuffer = await transformer.toBuffer()   // libvips -> librsvg -> UAF
```

The type-confusion that reaches it (`detectContentType`):

```ts
if ([0,0,0,0,0x66,0x74,0x79,0x70,0x61,0x76,0x69,0x66].every((b,i)=> !b || buffer[i]===b))
  return AVIF        // bytes 0-3 are wildcards: <!--ftypavif--> lands here
```

Minimal vulnerable snippet (JavaScript, the library's language):

```js
const sharp = require('sharp')
// attacker-controlled SVG bytes, starting with <!--ftypavif-->
await sharp(attackerBuffer).resize(64).toBuffer()
```

On the vulnerable build this throws
`Input buffer has corrupt header: glib: XML parse error: ... PCDATA invalid Char value 0`
(the UAF corrupts libxml2's entity string); on a fixed build it rasterizes.

## Preconditions

* **`sharp < 0.35.5`** must actually be installed (it is an `optionalDependency` of
  `next`, so a fresh `npm i next@15.5.27` gets it; a production image that ran
  `npm ci --omit=optional` does not, and Next then has no optimizer at all).
* **Image Optimization enabled**: default. `images: { unoptimized: true }` removes
  the surface. `images.loader: 'custom'` also removes it.
* **`images.dangerouslyAllowSVG` is NOT required.** The default `false` is bypassed
  because the buffer is typed `image/avif`, not `image/svg*`. This is the part that
  makes the bug surprising: a stock Next.js app is in scope.
* **Attacker-controlled SVG bytes must be fetchable by the optimizer.** The `url`
  parameter is allowlisted (`data:` and protocol-relative URLs are rejected, local
  paths must match `images.localPatterns`, remote hosts must match
  `images.remotePatterns`/`domains`). Typical delivery: an uploaded/static SVG that
  the app serves itself, or any remote host the config allows.
* **Platform**: glibc-based Linux x86-64 (the advisory says glibc; the prebuilt
  `@img/sharp-linux-x64` binary is the one that carries the vulnerable librsvg).
  The upstream UAF itself is platform independent; turning it into RCE needs the
  glibc heap and a non-PIE node binary (public RCE PoCs target official node
  v24.20.0 / v22.23.3; v20.20.2 only segfaults).
* **`w` and `q`** must be accepted values: `q` defaults to `images.qualities = [75]`,
  `w` must be one of `imageSizes`/`deviceSizes` (e.g. 64 / 640 / 1080). The
  optimizer caches successful rasters per `url+w+q`; failed ones are re-attempted.
* **No authentication**: `/_next/image` is public in every stock deployment.

## Spotting it in an app

Runtime fingerprint (best signal — the Next version alone is not enough):

```sh
node -e 'console.log(require("sharp").versions)'   # look at "rsvg" and "vips"
# rsvg 2.63.2+ -> fixed;  2.62.90 / 2.62.91, 2.61.2..2.61.4, 2.60.x, 2.57.x -> vulnerable
```

Lockfile / manifest patterns (npm / pnpm / yarn):

```
package-lock.json:
  "node_modules/sharp": { "version": "0.35.4" ...}
  "node_modules/@img/sharp-libvips-linux-x64": { "version": "1.3.3" }
pnpm-lock.yaml:
  sharp@0.35.4:
  '@img/sharp-libvips-linux-x64@1.3.3':
yarn.lock:
  "sharp@npm:0.35.4":
package.json:
  "next": "15.5.27"            # anything < 15.5.28 in the 15.x line
  "sharp": "^0.35.4" | "0.35.3" | "0.34.5"
```

`@img/sharp-libvips-*` versions: **1.3.4+ = fixed**, 1.3.3 and 1.2.x = vulnerable.
A Next upgrade alone is not enough if sharp is pinned lower: the 15.5.28/16.4.1
patches do not change the sniffing, they only raise the sharp floor.

Call-site / config greps:

```sh
grep -rn "unoptimized" next.config.*            # true => optimizer off, not reachable
grep -rn "dangerouslyAllowSVG" next.config.*    # irrelevant to this bug
grep -rn "remotePatterns\|images.domains" next.config.*   # widens delivery options
grep -rln "_next/image\|next/image" src app pages | head  # app uses the optimizer
# semgrep-ish: any sharp() on request data, e.g. upload/thumbnail handlers
grep -rnE "sharp\(\s*(req\.|body|buffer|file)" --include=*.ts --include=*.js .
```

Any Next.js app (>= 10.0.0) that serves `/_next/image` and has sharp < 0.35.5 is in
scope; the bug is in the framework, so a downstream "app" is simply a Next.js
deployment whose lockfile resolves to a vulnerable librsvg. Apps that expose an
SVG upload, a markdown/asset pipeline that stores SVGs, or an
`images.remotePatterns` allowlist are the easiest to attack.

## Payloads

| payload | shape | result |
|---|---|---|
| `poc/avif-uaf-5-long.svg` | `<!--ftypavif-->` + DTD with 5 entities, each an `<xi:include href="data:image/svg+xml;base64,…">` of a document redeclaring the same entity name with a 200-byte value | **fires on librsvg 2.61.2 (sharp 0.34.5, next 15.5.21)**: `200 image/avif`, body = raw SVG; fixed build rasterizes |
| `poc/avif-control.svg` | same prefix, no entities | rasterizes (`200 image/jpeg`) on **both** builds — proves sharp is present and working |
| `avif-uaf-5.svg` / `-12/-64` (short value `"R"`, from the public PoC) | same idea, inner value 1 byte | fires on librsvg 2.62.91 (sharp 0.35.4); **does not fire** on 2.61.2 — payload shape must match the librsvg build |
| `avif-uaf-5-long.svg` (200-byte value) | | fires on both 2.61.2 and 2.62.91 |
| `avif-uaf-256.svg` | 256 pairs | rejected by libxml2 amplification limit on both builds (not a usable oracle) |

What each one yields: the trigger only aborts the decode (a DoS-grade signal). To
get code execution the same document is turned into a heap-grooming + ROP payload
(public PoC `lion9453/CVE-2026-96889-nextjs-rce` `exploit.mjs`, non-PIE node only;
not run here). For detection the abort is the useful, harmless oracle: no shell, no
write, no persistence.

## Harness

`harness/` is a minimal Next.js app (Pages Router, one page, **stock** `next.config.js`)
that serves the payloads from `public/`. `harness/Dockerfile` takes two build args:

```
VERSION=15.5.21  SHARP=0.34.5     # vulnerable  (next 15.5.21, librsvg 2.61.2)
VERSION=15.5.28  SHARP=0.35.5     # fixed       (next 15.5.28, librsvg 2.63.2)
```

`lab.json` at the work-dir root builds and runs both sides (`lab build h-vuln harness
--build-arg VERSION=15.5.21 --build-arg SHARP=0.34.5`, then `lab run h h-vuln --port
8080`), and `GHSA-2464-fhr4-w9xw-harness.yaml` (id `ghsa-2464-fhr4-w9xw-harness`) validates the pair:

* request 1 `/_next/image?url=%2Favif-uaf-5-long.svg&w=64&q=75` →
  `200`, `Content-Type: image/avif`, body contains `<!--ftypavif-->` and `xi:include`
* request 2 `/_next/image?url=%2Favif-control.svg&w=64&q=75` →
  `200`, `Content-Type: image/jpeg` (sharp present and rasterizing)

the lab's nuclei wrapper → **MATCH**;
against the fixed harness → **NO MATCH**.

## Downstream apps assessed

| app | stars | library version | reachable? | auth | status |
|---|---|---|---|---|---|
| (no downstream app stood up — the library *is* the framework; see note) | — | — | — | none | not assessed |
| `eggent-ai/eggent` (self-hosted Next.js, ships its own security-update notes) | 366 | unknown (not fetched) | unknown | none expected | not assessed (budget) |
| `UllrAI/SaaS-Starter` (Next.js starter) | 293 | unknown | unknown | none expected | not assessed (budget) |
| `lion9453/CVE-2026-96889-nextjs-rce` (`app/` next 16.4.0 + sharp 0.35.4, `app15/` next 15.5.27 + sharp 0.35.4) | 2 | 16.4.0 / 15.5.27 + sharp 0.35.4 | yes (public PoC) | none | reference PoC, not a downstream finding |

Note on "downstream": GHSA-2464-fhr4-w9xw is a framework-level bug. Any Next.js
deployment with `/_next/image` enabled and a vulnerable `@img/sharp-libvips-*` is
affected; there is no application-level call site to look for. The practical
downstream check is therefore the lockfile/binary fingerprint in *Spotting it in an
app*, and the harness itself is already that deployment.

## Not yet tried

* RCE (not just abort) end-to-end against the harness — needs a non-PIE official
  node build plus the public ROP tables; deliberately not run (out of scope for a
  safe template, and the oracle is already unambiguous).
* `next@16.x` harness (16.4.0 vuln / 16.4.1 fixed) — same sink, same payload, not
  built here.
* musl build (`@img/sharp-linuxmusl-x64`) — untested; the advisory scopes the RCE
  to glibc.
* Delivery through `images.remotePatterns` (attacker-hosted SVG) and through an
  SVG upload endpoint — the harness serves the payload from `public/`.
* Other AVIF/HEIC/JP2 wildcard prefixes and other `BYPASS_TYPES` gaps
  (`PDF` is not in `BYPASS_TYPES` either; `HEIC` has the same wildcard but is
  bypassed).
* A real downstream application stood up end-to-end (budget).
