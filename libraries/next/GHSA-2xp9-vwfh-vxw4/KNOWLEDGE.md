# GHSA-2xp9-vwfh-vxw4 — Next.js Image Optimization AVIF → libheif heap buffer overflow

## Summary

GHSA-2xp9-vwfh-vxw4 is the Next.js advisory for a memory-safety bug in the native
`libheif` library that Next.js reaches through its built-in Image Optimization API
(`/_next/image`). When Next.js (before 15.5.24 / 16.3.3) optimizes an attacker-supplied
AVIF file, `sharp`/`libvips` calls `heif_decode_image()`. A crafted AVIF whose item graph
contains an `iden`-derived image that carries two Alpha planes of different bit depth makes
`HeifPixelImage::scale_nearest_neighbor()` allocate the destination Alpha plane from the
first (8-bit) plane and then write 16-bit samples through it, overflowing the heap
allocation by `(H-1)*stride(W) + 2*W - (stride(W)*H + 15)` bytes with attacker-influenced
`uint16` values. No authentication is required: anyone who can make the optimizer fetch an
attacker-controlled AVIF (any same-origin upload/attachment endpoint, or an allowed remote
pattern) and request `/_next/image?url=...&w=...&q=...` triggers it. In the lab the
128×128 variant aborts the Next.js process (`malloc(): invalid size (unsorted)`); smaller
variants corrupt the heap and still return a re-encoded WebP. The vendor advisory states
RCE was achieved against multiple applications. Fixed in Next.js 15.5.24 / 16.3.3 (AVIF
input is bypassed and `sharp`'s HEIF loader is blocked) and in libheif 1.23.2 / sharp
0.35.4 (duplicate Alpha planes are rejected).

## Package

- Advisory: **GHSA-2xp9-vwfh-vxw4** (no CVE id), repo `vercel/next.js`, severity critical.
- Ecosystem **npm**, package **`next`**.
  - Affected: `>= 10.0.0, < 15.5.24` and `>= 16.0.0, < 16.3.3`.
  - Patched: **15.5.24**, **16.3.3**.
  - Fix commits:
    - `409772ec807def20132d251ad48fd8d8ad4c73c2` (15.5.x) — AVIF added to `BYPASS_TYPES`;
      `sharp.block({operation:['VipsForeignLoad']})` + unblock of Jpeg/Nsgif/Png/Svg/Tiff/Webp.
    - `3a15b4ac6ac8e70b1a9b18ecc18e8434462899b3` (16.3.x) — same, removing
      `VipsForeignLoadHeif` from the unblock list.
    - `7a5937a8ab20b89d0a961f75eabb11577f5d5998` (main, PR #97875) — adds
      `experimental.imgOptDangerouslyAllowAVIF` (default `false`) gating AVIF decode + blur.
- Root-cause library: **libheif** (`strukturag/libheif`), advisory **GHSA-g89c-p67h-r497**
  (CVE-2026-84383), affected `>= v1.22.0, <= v1.23.1`, fixed **v1.23.2**, fix commit
  `f4fb8bde` ("Reject duplicate/mismatched-size Alpha planes").


| sharp | libvips | libheif | status |
|---|---|---|---|
| 0.34.3 | 8.17.1 | 1.20.1 | not affected (`transfer_channel_from_image_as` absent before 1.22.0) |
| 0.34.4 / 0.34.5 | 8.17.2 / 8.17.3 | 1.20.2 | not affected |
| 0.35.0 / 0.35.1 / 0.35.2 | 8.18.3 | 1.23.0 | **vulnerable** |
| 0.35.3 | 8.18.3 | 1.23.1 | **vulnerable** |
| 0.35.4 | 8.18.6 | 1.23.2 | fixed |
| 0.35.5 / 0.35.6 | 8.18.7 / 8.18.8 | 1.23.5 / 1.23.7 | fixed |

- `next`'s own `optionalDependencies.sharp`: 15.5.20–15.5.23 `^0.34.3`; 15.5.24
  `^0.34.3 || ^0.35.3`; 16.3.0–16.3.3 `^0.35.3`.
  So a plain `npm install next@15.5.21` pulls sharp 0.34.5 (libheif 1.20.2) and is **not**
  exploitable; an app is exposed when it forces sharp 0.35.0–0.35.3 (npm
  `overrides`/yarn `resolutions`/pnpm override, or no optional install of next's sharp and
  a top-level sharp 0.35.x), or when Next 16.0–16.3.2 has a lockfile pinning sharp 0.35.3.

## Sink

HTTP entry point (Next.js server, unauthenticated):

```
GET /_next/image?url=<encoded href>&w=<deviceSize>&q=<1..100>
Accept: image/webp
```

Server path (Next 15.5.21 `packages/next/src/server/image-optimizer.ts`):
`ImageOptimizerCache.validateParams` → `fetchInternalImage`/`fetchExternalImage` →
`imageOptimizer()` → `detectContentType(buffer)` (returns `image/avif` for
`....ftypavif`) → `optimizeImage()` → `getSharp()` → `sharp(buffer).rotate().resize(...).webp().toBuffer()`
→ libvips `heifload` → libheif `heif_decode_image()`.

Native sink (libheif 1.23.1, `libheif/image/pixelimage.cc` + `image-items/image_item.cc`):

```cpp
// ImageItem::decode_image() — alpha attachment
if ((alpha_image->get_width() != img->get_width()) ||
    (alpha_image->get_height() != img->get_height())) {
    alpha->scale_nearest_neighbor(scaled_alpha, img->get_width(), img->get_height(), limits);
}
img->transfer_channel_from_image_as(alpha, channel, heif_channel_Alpha); // no duplicate check

// HeifPixelImage::scale_nearest_neighbor()
if (has_channel(heif_channel_Alpha)) {
    out_img->add_channel(heif_channel_Alpha, width, height,
                         get_bits_per_pixel(heif_channel_Alpha), limits); // FIRST Alpha: 8-bit
}
...
for (const auto& component : m_storage) {      // iterates BOTH Alpha planes
    if (plane.m_bit_depth <= 8) { /* 8-bit copy */ }
    else {                                     // HDR planar branch for the 10-bit Alpha
        uint16_t* out_data = out_img->get_channel_memory<uint16_t>(channel, &out_stride);
        out_stride /= 2;
        for (uint32_t y = 0; y < out_h; y++)
            for (uint32_t x = 0; x < out_w; x++)
                out_data[y * out_stride + x] = in_data[iy * in_stride + ix]; // 2-byte write into 1-byte alloc
    }
}
```

Signatures:

```cpp
Error HeifPixelImage::scale_nearest_neighbor(std::shared_ptr<HeifPixelImage>& out_img,
                                             uint32_t width, uint32_t height,
                                             const heif_security_limits* limits) const;
void HeifPixelImage::transfer_channel_from_image_as(const std::shared_ptr<HeifPixelImage>& source,
                                                    heif_channel src_channel,
                                                    heif_channel dst_channel);
```

The `iden` item is what produces the duplicate Alpha: `ImageItem_iden::decode_compressed_image()`
returns the referenced item's fully-decoded image (already carrying its own Alpha), and the
base `ImageItem::decode_image()` then attaches the iden item's own Alpha on top.
`transfer_channel_from_image_as()` appends without checking that `heif_channel_Alpha` already
exists (`// TODO: check that dst_channel does not exist yet`), and `find_storage_for_channel()`
returns only the first Alpha, so the allocation uses the 8-bit plane while the loop writes
both.

## Preconditions

Required for exploitation:

1. **Next.js in an affected version** (`< 15.5.24` or `16.0.0–16.3.2`) with image optimization
   enabled (`images.unoptimized` is `false` by default; a normal `next start` server).
2. **sharp resolving to 0.35.0–0.35.3** (libheif 1.23.0/1.23.1). This is the key gate:
   - `next@15.5.21` optionalDependency is `sharp ^0.34.3` → 0.34.5 → libheif 1.20.2 →
     **not vulnerable** on a plain install. With a top-level `sharp@0.35.x`, npm still nests
     0.34.5 under `next` unless an `overrides`/`resolutions` entry forces 0.35.x.
   - `next@16.3.0–16.3.2` declare `sharp ^0.35.3`; a lockfile pinned to 0.35.3 is vulnerable,
     a fresh install resolving 0.35.6 is not.
3. **Attacker-controlled AVIF bytes reachable by the optimizer**:
   - `url=/...` (relative): allowed by default (`images.localPatterns` undefined ⇒ all local
     paths). Any same-origin route that returns user bytes (upload/avatar/attachment
     handler, user content in `public/`) is enough.
   - `url=https://...`: only if `images.remotePatterns` / `images.domains` match the host.
   - `w` must be one of `images.deviceSizes` ∪ `images.imageSizes` (defaults include 640,
     750, 828, 1080, 1200, 1920, 2048, 3840 and 16, 32, 48, 64, 96, 128, 256, 384); `q` in 1–100
     (unless `images.qualities` restricts).
   - The response `Content-Type` of the served file does not matter: Next.js sniffs the
     buffer (`detectContentType`). Bytes 4..11 = `ftypavif` ⇒ `image/avif`.
   - The client `Accept` header must select a configured output format. Default
     `images.formats = ['image/webp']`; `Accept: image/webp` makes Next.js call
     `sharp(...).webp()`, which decodes the input. If `image/avif` output is configured,
     `Accept: image/avif` also works.
4. **Payload must be AVIF (AV1/`av01` items), not HEIC.** sharp's prebuilt libvips is built
   without an HEVC decoder (`sharp.format.heif.input.fileSuffix == ['.avif']`); the vendor
   PoC's `hvc1` items cannot be decoded there. Also `image/heic` is in `BYPASS_TYPES` even in
   the vulnerable versions, so a `ftypheic` file is served unoptimized and never decoded.
5. **Trigger geometry**: the `iden` item (used as alpha) must decode to a size different
   from the primary color item so `scale_nearest_neighbor()` runs; the second Alpha plane
   must be 10/12-bit (`high_bitdepth=1` in its `av1C`) while the first Alpha is 8-bit.

Safe defaults / non-vulnerable configurations:

- Next.js ≥ 15.5.24 or ≥ 16.3.3: `image/avif` is in `BYPASS_TYPES` (returned unchanged) and
  `VipsForeignLoadHeif` is blocked in sharp.
- `experimental.imgOptDangerouslyAllowAVIF: true` (main-branch / 16.x only) deliberately
  re-enables the vulnerable path.
- sharp ≥ 0.35.4 / libheif ≥ 1.23.2: decode fails cleanly with
  `Destination image already has a plane for this channel (2.0)`, and Next.js falls back to
  serving the original AVIF.
- sharp 0.34.x / libheif 1.20.x: not affected by this bug.
- `images.unoptimized: true`, static export, or a server that does not serve `/_next/image`.

## Spotting it in an app

Lockfiles / dependency files:

- `package.json`: `"next": "15.5.2[0-3]"`, any `next` `< 15.5.24`, or `"next": "16.3.[0-2]"`.
- `package-lock.json`: `"node_modules/sharp": { "version": "0.35.3" ... }` (0.35.0–0.35.3);
  also look for `node_modules/next/node_modules/sharp` at 0.34.x shadowing a top-level
  0.35.x (then the app is NOT vulnerable).
- `pnpm-lock.yaml`: `sharp@0.35.3` (or 0.35.0–0.35.2); `pnpm why sharp` to see who uses it.
- `yarn.lock`: `"sharp@npm:0.35.3"`.
- `package.json` `overrides` / `resolutions` / `pnpm.overrides` forcing `sharp` to 0.35.x.
- Runtime: `node -e "console.log(require('sharp').versions)"` → `heif: "1.23.0"` or
  `"1.23.1"` means vulnerable.

Code / config patterns (semgrep-style):

- `images: { remotePatterns: [{ hostname: '**' }] }` or broad `domains` (remote delivery).
- Upload routes (`export async function POST(req)` reading `formData()`/`arrayBuffer()`)
  that write into `public/` or serve the bytes back from the same origin.
- Any `/_next/image?url=` usage; the route exists whenever image optimization is on.
- `optimizeImage(` / `getSharp(` imports from `next/dist/server/image-optimizer` (custom
  servers or blur generation via `next-image-loader` also decode local AVIF files at build
  time — `getBlurImage()` calls `optimizeImage()`).
- Not the sink: `dangerouslyAllowSVG`, `unoptimized`, `loader` overrides.

## Payloads

Files in `poc/`:

- `poc/gen_avif_poc.py` — generator for the AVIF (`av01`) form used against Next.js/sharp.
  Uses ffmpeg (`libaom-av1`) to encode 64×64 8-bit, 64×64 10-bit and W×H 8-bit grey frames,
  extracts the `av1C` box and item data from each single-image AVIF, then assembles the
  5-item file: item 1 `av01` 64×64 8-bit (alpha→2), item 2 `av01` 64×64 8-bit, item 3 `iden`
  (`dimg`→1, ispe 64×64, alpha aux of 5, own alpha→4), item 4 `av01` 64×64 10-bit,
  item 5 `av01` W×H 8-bit (primary, alpha→3). `ftyp` = `avif`/`avif`/`mif1`.
  Usage: `python3 gen_avif_poc.py out.avif <W> <H> 64`.
- `poc/gen_heic_poc.py` — verbatim vendor PoC (HEIC/`hvc1`, ffmpeg/libx265) for libheif
  builds that have an HEVC decoder (e.g. an ASan `heif-dec` build).
- `poc/poc_64x40.avif` (627 B), `poc/poc_40x64.avif` (627 B), `poc/poc_64x48.avif` (627 B),
  `poc/poc_128x128.avif` (630 B).
- `poc/decode_test.js` — minimal sharp decode harness used for the sweep.
- `poc/REQUESTS.md` — exact requests.

Overflow geometry (`stride(W) = round_up_16(max(64, W))`, `alloc = stride*H + 15`,
`write_end = (H-1)*stride + 2*W`; the HDR branch halves the stride, so the span grows only
by ~W bytes, not by the whole plane):

| output W×H (alpha 64×64) | alloc | write_end | overflow | observed |
|---|---|---|---|---|
| 40×64 | 4111 | 4112 | 1 B | sharp 0.35.2: DECODE_OK; Next.js: 200 image/webp |
| 48×64 | 4111 | 4128 | 17 B | sharp 0.35.2: abort `corrupted size vs. prev_size` |
| 56×64 | 4111 | 4144 | 33 B | sharp 0.35.2: abort `malloc(): invalid size (unsorted)` |
| 64×40 | 2575 | 2624 | 49 B | sharp 0.35.2: DECODE_OK; Next.js 15.5.21: 200 image/webp, server survives |
| 64×48 | 3087 | 3136 | 49 B | sharp 0.35.2: DECODE_OK |
| 64×56 | 3599 | 3648 | 49 B | sharp 0.35.2: DECODE_OK |
| 64×80 | 5135 | 5184 | 49 B | sharp 0.35.2: abort `corrupted size vs. prev_size` |
| 128×128 | 16399 | 16512 | 113 B | sharp 0.35.2/0.35.3: abort `double free or corruption (!prev)`; Next.js 15.5.21: connection reset, process exits 134 `malloc(): invalid size (unsorted)` |
| 256×256 | 65551 | 65792 | 241 B | sharp 0.35.2: abort `double free or corruption (!prev)` |

What each yields:

- **64×40 / 40×64** — decoder runs the vulnerable path, heap metadata is damaged (64×40
  writes ~40 bytes past the glibc usable size) but the process survives and the optimizer
  returns a WebP (`Content-Type: image/webp`, `RIFF....WEBP`, 102 bytes for a grey 64×40
  frame). This is what `GHSA-2xp9-vwfh-vxw4-harness.yaml` matches; fixed builds answer `image/avif` with the
  original bytes, so they do not match.
- **128×128** — deterministic unauthenticated process abort (`malloc(): invalid size`),
  i.e. a remote DoS primitive; the written values are the 10-bit AV1 samples, so with heap
  grooming this is the memory-corruption primitive the vendor describes as RCE.
- On the fixed libheif (0.35.4) the decode fails with
  `heif: Invalid input: Unspecified: Destination image already has a plane for this channel (2.0)`
  and Next.js `imageOptimizer` catches the error and falls back to the original AVIF
  (`Content-Type: image/avif`, unchanged bytes).

## Harness

- `harness/` — Next.js App Router app: `POST /api/upload` stores either a JSON
  `{"name","data":<base64>}` body or a raw `application/octet-stream` body under
  `/tmp/next-image-harness`; `GET /uploads/[name]` serves those bytes same-origin;
  `next.config.mjs` is empty (all defaults). `Dockerfile` takes build args
  `VERSION` (next version) and `SHARP_VERSION` (sharp version, also written to npm
  `overrides` so `next` uses it).
- `lab.json` at the work-directory root builds/runs both sides:
  - vuln: `VERSION=15.5.21`, `SHARP_VERSION=0.35.3` (libheif 1.23.1), target `h:3000`.
  - fixed: `VERSION=15.5.24`, `SHARP_VERSION=0.35.3`, target `hf:3000`.
- Manual rebuild:
  `lab build h-vuln harness --build-arg VERSION=15.5.21 --build-arg SHARP_VERSION=0.35.3`
  `lab run h h-vuln --port 3000`
- Validate: the lab's nuclei wrapper → `MATCH` on the
  vulnerable container, `NO MATCH` on the fixed one.
- `GHSA-2xp9-vwfh-vxw4-harness.yaml` (id `ghsa-2xp9-vwfh-vxw4-harness`): request 1 uploads `poc_64x40.avif` as
  base64 JSON, request 2 fetches `/_next/image?url=/uploads/ghsa-2xp9.avif&w=640&q=75` with
  `Accept: image/webp`; `req-condition: true`, `matchers-condition: and`, three matchers
  (both statuses 200; `Content-Type` contains `image/webp`; body words `RIFF` and `WEBP`).
- Extra validation: Next.js 15.5.21 + sharp 0.35.4 (libheif 1.23.2) also gives `NO MATCH`
  and no crash (falls back to `image/avif`).

## Downstream apps assessed

| app | stars | library version | reachable? | auth | status |
|---|---|---|---|---|---|
| calcom/cal.com | 51192 | next 16.4.3 (fixed), sharp 0.33.5 (not affected) | n/a | n/a | not affected |
| formbricks/formbricks | 13472 | next 16.4.5 (fixed), sharp 0.35.5 (libheif 1.23.5, fixed) | n/a | n/a | not affected |
| langfuse/langfuse | 39261 | next 16.5.3 (fixed) | n/a | n/a | not affected |
| documenso/documenso | 16234 | root sharp ^0.35.5 (fixed); apps/web package.json not fetched (404) | n/a | n/a | not affected (sharp) |
| openstatusHQ/openstatus | 9338 | next/sharp via pnpm catalog (not resolved) | n/a | n/a | inconclusive |
| dub-inc/dub | – | repo not found (404) | n/a | n/a | not assessed |

- All popular self-hosted Next.js apps checked on their current `main` branch already use
  fixed Next.js (≥16.4) and/or fixed sharp (≥0.35.4). The exposed population is deployments
  pinned to Next 15.5.20–15.5.23 with forced sharp 0.35.0–0.35.3, or Next 16.0–16.3.2 with
  a lockfile pinning sharp 0.35.3.
- GitHub code search for `"sharp": "0.35.3"` / `"next": "16.3.2"` package.json hits returned only
  small personal/template repositories (largest 2036 stars), none a self-hosted
  enterprise app with a reachable unauthenticated upload + image optimizer.

## Not yet tried

- Build a pure libheif ASan `heif-dec` at v1.23.1/v1.23.2 and run the vendor HEIC PoC
  (`poc/gen_heic_poc.py`) to reproduce the advisory's exact ASan trace (not needed for the
  Next.js path because sharp has no HEVC decoder).
- Test Next.js 16.3.2 + sharp 0.35.3 (natural pairing, no overrides) and 16.3.3 (fixed)
  as a second harness pair.
- Search lockfile-level data (e.g. GitHub search for `sharp@0.35.3` in `pnpm-lock.yaml`)
  for a self-hosted app pinned to the vulnerable combination and test whether it has an
  unauthenticated upload/serve endpoint.
- Heap-grooming / RCE payload work on top of the 128×128 abort (out of scope for safe
  templates; the written values are the 10-bit alpha samples).
