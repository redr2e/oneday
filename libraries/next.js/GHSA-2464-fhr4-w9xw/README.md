# GHSA-2464-fhr4-w9xw: Next.js Image Optimization API - librsvg use-after-free (SVG typed as AVIF) - GHSA-2464-fhr4-w9xw

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: Next.js
- Source: https://github.com/vercel/next.js
- Affected: not known
- Fixed: not known
- Tested, vulnerable: next 15.5.21 (sharp 0.34.5, @img/sharp-libvips-linux-x64 1.2.4, libvips 8.17.3, librsvg 2.61.2)
- Tested, fixed: next 15.5.28 (sharp 0.35.5, @img/sharp-libvips-linux-x64 1.3.4, libvips 8.18.7, librsvg 2.63.2)

## The bug

Next.js detects the image type of an upstream image from its first bytes only.
The AVIF signature check treats bytes 0-3 as wildcards, so an SVG document that
starts with the XML comment <!--ftypavif--> is typed image/avif. AVIF is not in
BYPASS_TYPES and is not image/svg*, so the buffer is handed to sharp -> libvips ->
librsvg even with the stock configuration (images.dangerouslyAllowSVG stays off).
sharp < 0.35.5 bundles a librsvg (< 2.63.2) that frees an xmlEntity still used by
libxml2 when an XInclude'd document redeclares an entity name (RUSTSEC-2026-0305,
CVE-2026-96889) - a use-after-free that is exploitable for RCE on glibc Linux.
Oracle: on a vulnerable build the decode aborts and the optimizer's catch-all
returns the upstream buffer untouched, so the response keeps Content-Type
image/avif and its body is the raw payload SVG. A fixed build rasterizes it to
image/jpeg. The second request is a valid SVG with the same prefix: it must come
back as image/jpeg, which proves sharp is installed and working, so the raw-body
response cannot be explained by a missing sharp module.

- Class: not classified (CWE-1395)
- CVSS: `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`

## What an attacker can do with it

Next.js detects the image type of an upstream image from its first bytes only.
The AVIF signature check treats bytes 0-3 as wildcards, so an SVG document that
starts with the XML comment <!--ftypavif--> is typed image/avif. AVIF is not in
BYPASS_TYPES and is not image/svg*, so the buffer is handed to sharp -> libvips ->
librsvg even with the stock configuration (images.dangerouslyAllowSVG stays off).
sharp < 0.35.5 bundles a librsvg (< 2.63.2) that frees an xmlEntity still used by
libxml2 when an XInclude'd document redeclares an entity name (RUSTSEC-2026-0305,
CVE-2026-96889) - a use-after-free that is exploitable for RCE on glibc Linux.
Oracle: on a vulnerable build the decode aborts and the optimizer's catch-all
returns the upstream buffer untouched, so the response keeps Content-Type
image/avif and its body is the raw payload SVG. A fixed build rasterizes it to
image/jpeg. The second request is a valid SVG with the same prefix: it must come
back as image/jpeg, which proves sharp is installed and working, so the raw-body
response cannot be explained by a missing sharp module.

## Preconditions

- Account on the target needed: no

## Run the PoC

```sh
nuclei -t GHSA-2464-fhr4-w9xw-harness.yaml -u http://<host>:<port>
```

Also here:

- [poc/README.md](poc/README.md)
- [poc/avif-control.svg](poc/avif-control.svg)
- [poc/avif-uaf-5-long.svg](poc/avif-uaf-5-long.svg)
- [poc/gen-payload.py](poc/gen-payload.py)

Validation: VALIDATED on 2026-12-31. Fires on the vulnerable build: yes. Silent on the fixed build: yes.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t h-vuln --build-arg VERSION=15.5.21 --build-arg SHARP=0.34.5 harness
docker run -d --name h --network lab -p 127.0.0.1:8080:8080 h-vuln
```

**Fixed / control side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t h-fixed --build-arg VERSION=15.5.28 --build-arg SHARP=0.35.5 harness
docker run -d --name h --network lab -p 127.0.0.1:8080:8080 h-fixed
```

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/vercel/next.js/security/advisories/GHSA-2464-fhr4-w9xw
- https://rustsec.org/advisories/RUSTSEC-2026-0305.html
- https://github.com/rafabd1/VectorFreed
- https://github.com/lion9453/CVE-2026-96889-nextjs-rce
- https://github.com/advisories/GHSA-2464-fhr4-w9xw
- https://nvd.nist.gov/vuln/detail/CVE-2026-96889
- https://github.com/vercel/next.js/commit/5e3b687b5edb868b064bdc058d768a7021e7f6ad
- https://github.com/vercel/next.js/commit/9571ec899f063df6533351bec390ccb2cc0af6a3
- https://github.com/vercel/next.js/releases/tag/v15.5.28
- https://github.com/vercel/next.js/releases/tag/v16.4.1
