# GHSA-2xp9-vwfh-vxw4: Next.js image optimization AVIF duplicate-alpha heap overflow (libheif GHSA-g89c-p67h-r497)

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: Next.js
- Source: https://github.com/vercel/next.js
- Affected: not known
- Fixed: not known
- Tested, vulnerable: 15.5.21
- Tested, fixed: 15.5.24

## The bug

Next.js < 15.5.24 (and < 16.3.3) decodes attacker-controlled AVIF input in
the image optimization API with sharp/libheif.  A crafted AVIF whose item
graph contains an iden-derived image with two Alpha planes of different
bit depth makes libheif 1.22.0 - 1.23.1 write 16-bit samples into an 8-bit
Alpha allocation in HeifPixelImage::scale_nearest_neighbor() (heap buffer
overflow, CWE-787).  This template uploads a harmless 64x40 variant of the
vendor PoC through the application's own upload endpoint, asks
/_next/image to optimize it and matches the re-encoded WebP response that
only a vulnerable decoder produces; the fixed builds bypass/refuse AVIF
input and answer with the original image/avif bytes instead.

- Class: not classified (CWE-787)
- CVSS: `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`

## What an attacker can do with it

Next.js < 15.5.24 (and < 16.3.3) decodes attacker-controlled AVIF input in
the image optimization API with sharp/libheif.  A crafted AVIF whose item
graph contains an iden-derived image with two Alpha planes of different
bit depth makes libheif 1.22.0 - 1.23.1 write 16-bit samples into an 8-bit
Alpha allocation in HeifPixelImage::scale_nearest_neighbor() (heap buffer
overflow, CWE-787).  This template uploads a harmless 64x40 variant of the
vendor PoC through the application's own upload endpoint, asks
/_next/image to optimize it and matches the re-encoded WebP response that
only a vulnerable decoder produces; the fixed builds bypass/refuse AVIF
input and answer with the original image/avif bytes instead.

## Preconditions

- Account on the target needed: no

## Run the PoC

```sh
nuclei -t GHSA-2xp9-vwfh-vxw4-harness.yaml -u http://<host>:<port>
```

Also here:

- [poc/REQUESTS.md](poc/REQUESTS.md)
- [poc/decode_test.js](poc/decode_test.js)
- [poc/gen_avif_poc.py](poc/gen_avif_poc.py)
- [poc/poc_128x128.avif](poc/poc_128x128.avif)
- [poc/poc_40x64.avif](poc/poc_40x64.avif)
- [poc/poc_64x40.avif](poc/poc_64x40.avif)
- [poc/poc_64x48.avif](poc/poc_64x48.avif)

Validation: VALIDATED on 2026-12-31. Fires on the vulnerable build: yes. Silent on the fixed build: yes.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:3000/`):

```sh
docker build -t h-vuln --build-arg VERSION=15.5.21 --build-arg SHARP_VERSION=0.35.3 harness
docker run -d --name h --network lab -p 127.0.0.1:3000:3000 h-vuln
```

**Fixed / control side** (target `http://127.0.0.1:3000/`):

```sh
docker build -t h-fixed --build-arg VERSION=15.5.24 --build-arg SHARP_VERSION=0.35.3 harness
docker run -d --name hf --network lab -p 127.0.0.1:3000:3000 h-fixed
```

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/advisories/GHSA-2xp9-vwfh-vxw4
- https://github.com/strukturag/libheif/security/advisories/GHSA-g89c-p67h-r497
- https://github.com/vercel/next.js/pull/97875
- https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4
- https://github.com/vercel/next.js/pull/97931
- https://github.com/vercel/next.js/commit/3a15b4ac6ac8e70b1a9b18ecc18e8434462899b3
- https://github.com/vercel/next.js/commit/409772ec807def20132d251ad48fd8d8ad4c73c2
- https://github.com/vercel/next.js/commit/7a5937a8ab20b89d0a961f75eabb11577f5d5998
- https://github.com/vercel/next.js/releases/tag/v15.5.24
- https://github.com/vercel/next.js/releases/tag/v16.3.3
