# GHSA-cg2g-xh64-v4q7: DOMPurify SAFE_FOR_TEMPLATES bypass in attached shadow root (GHSA-cg2g-xh64-v4q7)

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: DOMPurify
- Source: https://github.com/cure53/DOMPurify
- Affected: not known
- Fixed: not known
- Tested, vulnerable: 3.4.16
- Tested, fixed: 3.4.17

## The bug

DOMPurify 3.4.4 - 3.4.16 with SAFE_FOR_TEMPLATES:true and a DOM-returning
mode (IN_PLACE / RETURN_DOM / RETURN_DOM_FRAGMENT) sanitizes the text nodes
of an attached shadow root only per node. A template expression split across
two text nodes by a disallowed separator element (`$` <object> `{...}`)
re-forms once the separator is removed and is never re-examined: the
post-walk `_scrubTemplateExpressions` safety net normalizes and re-strips
the light DOM and <template>.content but never enters an attached shadow
root. The reconstituted expression is then evaluated by the application's
template engine.

The harness is a server-side component renderer that injects the `html`
request parameter into a shadow root, sanitizes the host node in place with
SAFE_FOR_TEMPLATES and serializes the result as declarative shadow DOM.
The same markup is placed in the light DOM as a control: the light-DOM
copy is scrubbed in every version, only the shadow copy survives.

- Class: not classified (CWE-79)
- CVSS: 3.1 `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N`

## What an attacker can do with it

DOMPurify 3.4.4 - 3.4.16 with SAFE_FOR_TEMPLATES:true and a DOM-returning
mode (IN_PLACE / RETURN_DOM / RETURN_DOM_FRAGMENT) sanitizes the text nodes
of an attached shadow root only per node. A template expression split across
two text nodes by a disallowed separator element (`$` <object> `{...}`)
re-forms once the separator is removed and is never re-examined: the
post-walk `_scrubTemplateExpressions` safety net normalizes and re-strips
the light DOM and <template>.content but never enters an attached shadow
root. The reconstituted expression is then evaluated by the application's
template engine.

The harness is a server-side component renderer that injects the `html`
request parameter into a shadow root, sanitizes the host node in place with
SAFE_FOR_TEMPLATES and serializes the result as declarative shadow DOM.
The same markup is placed in the light DOM as a control: the light-DOM
copy is scrubbed in every version, only the shadow copy survives.

## Preconditions

- Account on the target needed: no

## Run the PoC

```sh
nuclei -t GHSA-cg2g-xh64-v4q7-harness.yaml -u http://<host>:<port>
```

Also here:

- [poc/payload.html](poc/payload.html)
- [poc/requests.md](poc/requests.md)
- [poc/vulnerable-snippet.js](poc/vulnerable-snippet.js)

Validation: VALIDATED on 2026-12-31. Fires on the vulnerable build: yes. Silent on the fixed build: yes.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t h-vuln --build-arg VERSION=3.4.16 harness
docker run -d --name h --network lab -p 127.0.0.1:8080:8080 h-vuln
```

**Fixed / control side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t h-fixed --build-arg VERSION=3.4.17 harness
docker run -d --name h --network lab -p 127.0.0.1:8080:8080 h-fixed
```

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/cure53/DOMPurify/security/advisories/GHSA-cg2g-xh64-v4q7
- https://github.com/cure53/DOMPurify/pull/1672
- https://github.com/cure53/DOMPurify/commit/a77a3e78b59f72fa4d1c83f22e121ad9cc7d3575
- https://github.com/advisories/GHSA-cg2g-xh64-v4q7
- https://github.com/cure53/DOMPurify/releases/tag/3.4.17
