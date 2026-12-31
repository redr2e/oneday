# GHSA-gvmj-g25r-r7wr: DOMPurify SAFE_FOR_TEMPLATES bypass in <template> content (GHSA-gvmj-g25r-r7wr)

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: DOMPurify
- Source: https://github.com/cure53/DOMPurify
- Affected: not known
- Fixed: not known
- Tested, vulnerable: 3.4.7
- Tested, fixed: 3.4.8

## The bug

DOMPurify with SAFE_FOR_TEMPLATES: true and a DOM output mode (RETURN_DOM,
RETURN_DOM_FRAGMENT or IN_PLACE) does not scrub template expressions that
only form after adjacent text nodes inside <template>.content are merged.
The final _scrubTemplateExpressions pass walks with a NodeIterator and
node.normalize(), neither of which descends into the template content
DocumentFragment. The harness sanitizes the request body and echoes the
first <template>'s content after normalize(); a vulnerable build returns
the reassembled ${...} expression, a fixed build returns a blanked string.

- Class: not classified (CWE-79)
- CVSS: `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N`

## What an attacker can do with it

DOMPurify with SAFE_FOR_TEMPLATES: true and a DOM output mode (RETURN_DOM,
RETURN_DOM_FRAGMENT or IN_PLACE) does not scrub template expressions that
only form after adjacent text nodes inside <template>.content are merged.
The final _scrubTemplateExpressions pass walks with a NodeIterator and
node.normalize(), neither of which descends into the template content
DocumentFragment. The harness sanitizes the request body and echoes the
first <template>'s content after normalize(); a vulnerable build returns
the reassembled ${...} expression, a fixed build returns a blanked string.

## Preconditions

- Account on the target needed: no

## Run the PoC

```sh
nuclei -t GHSA-gvmj-g25r-r7wr-harness.yaml -u http://<host>:<port>
```

Also here:

- [poc/payloads.txt](poc/payloads.txt)
- [poc/requests.md](poc/requests.md)
- [poc/vulnerable-snippet.js](poc/vulnerable-snippet.js)

Variables of `GHSA-gvmj-g25r-r7wr-harness.yaml` (set with `-var name=value`): `marker` (default `{DOMPURIFY_TEMPLATE_BYPASS_7f3a}`).

Validation: VALIDATED on 2026-12-31. Fires on the vulnerable build: yes. Silent on the fixed build: yes.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

```sh
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t h-vuln --build-arg VERSION=3.4.7 harness
docker run -d --name h --network lab -p 127.0.0.1:8080:8080 h-vuln
```

**Fixed / control side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t h-fixed --build-arg VERSION=3.4.8 harness
docker run -d --name h --network lab -p 127.0.0.1:8080:8080 h-fixed
```

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/cure53/DOMPurify/security/advisories/GHSA-gvmj-g25r-r7wr
- https://github.com/advisories/GHSA-gvmj-g25r-r7wr
