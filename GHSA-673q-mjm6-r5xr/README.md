# GHSA-673q-mjm6-r5xr: Next.js: unauthenticated RCE via `use cache` typed-array Flight framing desync (Server Action invocation)

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: Next.js
- Vendor: Vercel
- Source: https://github.com/vercel/next.js
- Affected: 16.0.0 - 16.4.0 (bundled react-server-dom-webpack 19.0.0-19.3.0)
- Fixed: 16.4.1
- Tested, vulnerable: 16.3.3
- Tested, fixed: 16.4.1

## The bug

Next.js 16.0.0 - 16.4.0 with App Router Cache Components bundles a React
Server Components runtime that mis-frames multiple typed-array views over
one shared ArrayBuffer. A `use cache` function returning such views stores
a cached Flight stream whose second view is written with its length header
but no payload; when the stream is decoded the parser over-reads the
declared length into caller-supplied bytes and resumes parsing there.
Forged Flight rows turn the cached value into a thenable whose `then` is a
real Server Action, invoking it with attacker-chosen arguments. This
template runs a harmless `echo` of a random marker through the invoked
Server Action and matches the marker in the rendered response.

- Class: Deserialization of untrusted data (CWE-502): React Flight framing desync leading to Server Action invocation / RCE (CWE-502)
- CVSS: 9.5 `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N`

## What an attacker can do with it

An unauthenticated attacker who can reach a page whose `use cache` function returns multiple typed-array views over one ArrayBuffer can make the server deserialize attacker-chosen Flight rows and invoke a Server Action with attacker-chosen arguments from a single GET; where that action performs privileged work (the lab action shells out), this yields remote command execution on the server.

- inject attacker-controlled Flight protocol rows into the server-side cache read-back
- invoke a Server Action reachable from the page with arbitrary bound arguments, without a Next-Action header or an Origin check
- read the invoked action's return value from the rendered response

### Taking it further

The primitive is a Server Action invocation, not a generic gadget: turning it into command execution needs an action that does something dangerous with its arguments (the lab's runMaintenanceJob runs a shell command; real apps often have 'run our internal tool' actions). With a safer action, the same primitive still gives arbitrary server-function invocation with attacker-chosen arguments. The client decoder also has a dev-only `$E` eval path that would be a second route in development builds (not exercised). Not tested: other action shapes, `next dev`, other affected 16.x versions, action-id discovery from JS chunks in the nuclei template (the template uses the $ACTION_ID_ hidden field in HTML).

## Preconditions

- Account on the target needed: no
- Next.js 16.0.0 - 16.4.0 with App Router and Cache Components (`cacheComponents: true` / `use cache`)
- a `use cache` function returning multiple typed arrays that share one ArrayBuffer (the first view larger than 4096 bytes so it is written directly to the byte stream) plus an attacker-influenced value
- a Server Action whose id is discoverable from the page/JS and whose behaviour is useful to the attacker
- network access to the Next.js server; no authentication

## Run the PoC

```sh
nuclei -t GHSA-673q-mjm6-r5xr.yaml -u http://<host>:<port>
python3 poc.py <host> <port>
```

Variables of `GHSA-673q-mjm6-r5xr.yaml` (set with `-var name=value`): `nl` (default `\n`).

### What proves it

poc.py prints `ONEDAY-PROOF: ...` containing the output of `id` and a random `ONEDAY-<hex>` marker produced by the Server Action that the desync invoked on the target; template.yaml matches HTTP 200 plus a random `{{randstr}}` echoed by that same action. The marker is only sent base64-encoded inside the annotation blob, so its plaintext can only appear in the response if the forged rows were parsed and the action executed. On the fixed build (16.4.1) the annotation stays `Uint8Array(8308)` and the marker never appears.

Validation: VALIDATED on 2027-01-01. Fires on the vulnerable build: no. Silent on the fixed build: not tested.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:3000/`):

```sh
docker build -t next-vuln --build-arg NEXT_VERSION=16.3.3 --build-arg REACT_VERSION=19.3.0 app
docker run -d --name app --network lab -p 127.0.0.1:3000:3000 next-vuln
```

**Fixed / control side** (target `http://127.0.0.1:3000/`):

```sh
docker build -t next-fixed --build-arg NEXT_VERSION=16.4.1 --build-arg REACT_VERSION=19.3.1 app
docker run -d --name app --network lab -p 127.0.0.1:3000:3000 next-fixed
```

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/vercel/next.js/security/advisories/GHSA-673q-mjm6-r5xr
- https://github.com/vercel/next.js/commit/a4cea6aec5da89d116b8960e113189cf51745d2f
- https://github.com/briskets/CVE-2026-126187-poc
