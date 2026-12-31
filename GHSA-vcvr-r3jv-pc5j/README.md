# GHSA-vcvr-r3jv-pc5j: Next.js next/og ImageResponse: unauthenticated SVG injection in satori to remote code execution

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: Next.js
- Vendor: Vercel
- Source: https://github.com/vercel/next.js
- Affected: Next.js >= 16.2.0 < 16.3.6 (Node.js runtime, sharp installed); satori >= 0.0.27 < 0.33.5
- Fixed: 16.3.6 (satori 0.33.5, commit 26a52aff)
- Tested, vulnerable: 16.3.3
- Tested, fixed: 16.3.6

## The bug

Next.js 16.2.0 through 16.3.5 render Node.js ImageResponse (next/og) output with
the bundled satori 0.25.0, which serialises inline <svg> nodes without escaping
attribute values or text. An attacker-controlled value placed in an SVG node
breaks out of the surrounding element and injects arbitrary SVG markup into the
document that sharp (libvips 8.18.6 / librsvg 2.62.91 / libxml2 2.15.3) rasterises.
The injected markup uses an XInclude reference with nested DTD entities to
corrupt the native parser and pivot execution into a ROP chain that calls
execve. This template runs a harmless node HTTP echo server; the follow-up
requests ask for a random per-run path and confirm that the server reflects it,
proving code execution in the server process. Side effect: the target's node
process is replaced by the echo server (the Next.js app stops serving until the
container is restarted).

- Class: Improper encoding/escaping of output (SVG injection) leading to remote code execution (CWE-116)
- CVSS: 9.5 `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`

## What an attacker can do with it

An unauthenticated request to a Node.js ImageResponse route that passes attacker-controlled text into an inline <svg> node injects arbitrary SVG markup into the document rasterised by sharp. With sharp's native librsvg/libxml2 stack, the injected markup corrupts the SVG parser and executes a command in the Next.js server process.

- inject arbitrary SVG markup into the rendered image (proven by a 500x150 red rect: 75,000 red pixels in the returned PNG; 0 on the fixed build)
- execute a command as the Next.js server process (proven by a node HTTP echo server that answers a per-run random path with that path, after execve replaced the Next.js process)
- the exploit is blind: execve replaces the Node process, so the HTTP response to the exploit request is lost and the command's output must be observed out of band or through a server the command starts

### Taking it further

From the code-execution primitive an attacker can run any command as the server process, for example reading the container's environment variables, mounted secrets or cloud metadata and exfiltrating them out of band, or starting a reverse shell; the exploit request itself only needs one unauthenticated HTTP POST. I did not test credential harvesting, reverse shells, persistence, lateral movement or file exfiltration. On the injection-only level, librsvg processed XInclude and DTD entities (tested) but refused http(s) external resource loads in this build, so no SSRF was observed; data: and file: URLs are accepted by librsvg.

## Preconditions

- Account on the target needed: no
- Next.js >= 16.2.0 < 16.3.6 using the Node.js ImageResponse implementation (Edge is not affected)
- a route passes attacker-controlled data into SVG content, attributes or styles (for example a <title> child of an inline <svg>)
- sharp installed so the native librsvg/libxml2 rasteriser is used instead of the resvg wasm renderer
- for the published ROP offsets: official Node.js v24.20.0 linux-x64 and sharp 0.35.4 (libvips 8.18.6, librsvg 2.62.91, libxml2 2.15.3)

## Run the PoC

**Intrusive:** it changes state on the target. Read the template first.

```sh
nuclei -t GHSA-vcvr-r3jv-pc5j.yaml -u http://<host>:<port>
python3 poc.py <host> <port>
```

### What proves it

poc.py sends the injection payload to /api/og. The payload makes the target execute `node -e "require('http').Server((q,s)=>s.end(q.url)).listen(3e3)"`, which replaces the Next.js process with a server that answers every request with the URL it received. poc.py then requests /<random nonce> and requires the body to be exactly /<nonce>: only a process running attacker-supplied code can reflect a value chosen after the exploit request. A fixed 16.3.6 target escapes the value, returns a normal PNG for the payload, keeps serving its own application and answers the nonce path with a 404, so no nonce is ever reflected. Because the replacement is permanent, poc.py also recognises a target that an earlier exploit request already replaced (the pre-flight request /api/og?value=hello is answered with the request URL instead of a PNG) and still verifies the echo server with a fresh nonce.

Validation: VALIDATED on 2026-12-31. Fires on the vulnerable build: yes. Silent on the fixed build: yes.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:3000/`):

```sh
docker build -t og-vuln --build-arg NEXT_VERSION=16.3.3 --build-arg BASE_IMAGE=node:24.20.0-bookworm-slim og-app
docker run -d --name ogvuln --network lab -p 127.0.0.1:3000:3000 og-vuln
```

**Fixed / control side** (target `http://127.0.0.1:3000/`):

```sh
docker build -t og-fixed --build-arg NEXT_VERSION=16.3.6 --build-arg BASE_IMAGE=node:24.20.0-bookworm-slim og-app
docker run -d --name ogfixed --network lab -p 127.0.0.1:3000:3000 og-fixed
```

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/vercel/next.js/security/advisories/GHSA-vcvr-r3jv-pc5j
- https://github.com/vercel/next.js/commit/868fad38690d72088868f299fa2bef339b26838e
- https://github.com/vercel/satori/commit/26a52affc031216fee5882b6e965c8dbc7ac1782
- https://github.com/EQSTLab/CVE-2026-94545
- https://github.com/advisories/GHSA-vcvr-r3jv-pc5j
- https://github.com/vercel/satori/security/advisories/GHSA-wx4j-mvgx-mqwp
- https://github.com/vercel/next.js/releases/tag/v16.3.6
