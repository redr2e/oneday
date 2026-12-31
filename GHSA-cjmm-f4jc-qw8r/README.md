# GHSA-cjmm-f4jc-qw8r: DOMPurify: ADD_ATTR predicate short-circuit skips URI validation, letting javascript: URLs survive sanitization

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: DOMPurify
- Vendor: Cure53
- Source: https://github.com/cure53/DOMPurify
- Affected: 3.3.0 - 3.4.1
- Fixed: 3.4.2
- Tested, vulnerable: 3.4.1
- Tested, fixed: 3.4.2

## The bug

DOMPurify 3.3.0 through 3.4.1 short-circuits attribute validation when the
application-supplied ADD_ATTR predicate (EXTRA_ELEMENT_HANDLING.attributeCheck)
accepts an attribute/tag pair: _isValidAttribute() returns true before
IS_ALLOWED_URI validation runs. A javascript: URI carried in an attribute
the predicate allows (here href on <a>) therefore survives sanitization and
reaches the DOM, allowing DOM-based XSS when the link is activated. The
probed endpoint sanitizes user-supplied HTML with DOMPurify configured with
such a predicate and renders the sanitized markup back into the page.
Fixed in 3.4.2 (commit 6bc35973f0c6e7fa2344037af024fe0cf9cfa6e2).

- Class: URI validation bypass / DOM-based XSS (permissive attribute allowlist predicate) (CWE-183)
- CVSS: 5.3 `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N`

## What an attacker can do with it

When an application sanitizes untrusted HTML with DOMPurify configured with a function-valued ADD_ATTR predicate, any attribute the predicate accepts (e.g. href on <a>) is returned with a javascript: URL intact. Rendering that sanitized markup and activating the link runs script in the page origin (DOM-based XSS).

- make javascript: URIs survive DOMPurify sanitization in attributes accepted by the ADD_ATTR predicate
- obtain sanitizer output that executes script in the application origin when the crafted link is activated

### Taking it further

The primitive is a sanitizer bypass: an attacker who controls HTML that the application sanitizes and renders gets back an executable javascript: link. Code execution requires the victim to click it (the advisory describes clicking it inside an iframe); after that the attacker has script in the application origin and could act with the victim's session. Neither the browser click nor any post-XSS step was tested here; the PoC stops at the sanitizer output.

## Preconditions

- Account on the target needed: no
- application sanitizes attacker-controlled HTML with DOMPurify and renders the sanitized result into a page
- application passes ADD_ATTR as a predicate function that returns true for the target attribute/tag pair (e.g. href on <a>)
- victim activates the surviving link

## Run the PoC

```sh
nuclei -t GHSA-cjmm-f4jc-qw8r.yaml -u http://<host>:<port>
python3 poc.py <host> <port>
```

### What proves it

poc.py sends <a href="javascript:alert(1)" onclick="alert(2)">click</a> to the sanitizer endpoint and prints ONEDAY-PROOF only when the rendered sanitized markup still contains href="javascript:alert(1)". The non-predicate attribute onclick is stripped, and a control payload <img src="javascript:alert(3)"> (src not accepted by the predicate) is stripped to <img> on both builds, so the surviving javascript: href can only come from the predicate short-circuit. On DOMPurify 3.4.2 the href is removed (<a>click</a>) and poc.py exits 1.

Validation: VALIDATED on 2026-12-31. Fires on the vulnerable build: yes. Silent on the fixed build: yes.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:3000/`):

```sh
docker build -t dompurify-vuln --build-arg DOMPURIFY_VERSION=3.4.1 app
docker run -d --name app --network lab -p 127.0.0.1:3000:3000 dompurify-vuln
```

**Fixed / control side** (target `http://127.0.0.1:3000/`):

```sh
docker build -t dompurify-fixed --build-arg DOMPURIFY_VERSION=3.4.2 app
docker run -d --name app --network lab -p 127.0.0.1:3000:3000 dompurify-fixed
```

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/advisories/GHSA-cjmm-f4jc-qw8r
- https://github.com/cure53/DOMPurify/security/advisories/GHSA-cjmm-f4jc-qw8r
- https://github.com/cure53/DOMPurify/commit/6bc35973f0c6e7fa2344037af024fe0cf9cfa6e2
- https://github.com/cure53/DOMPurify/releases/tag/3.4.2
- https://github.com/cure53/DOMPurify/releases/tag/3.3.2
