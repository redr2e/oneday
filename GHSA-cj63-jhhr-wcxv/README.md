# GHSA-cj63-jhhr-wcxv: DOMPurify: USE_PROFILES prototype pollution lets event handler attributes survive sanitization

For authorized testing only. Machine-readable version: [poc.json](poc.json). Research write-up: [KNOWLEDGE.md](KNOWLEDGE.md).

## Software and versions

- Software: DOMPurify
- Vendor: Cure53
- Source: https://github.com/cure53/DOMPurify
- Affected: 3.2.0 - 3.3.1 (GHSA range: all versions before 3.3.2; verified in source for 3.2.0-3.3.1 and tested on 3.3.1)
- Fixed: 3.3.2
- Tested, vulnerable: 3.3.1
- Tested, fixed: 3.3.2

## The bug

DOMPurify before 3.3.2 rebuilds ALLOWED_ATTR as a plain Array when USE_PROFILES
is enabled without a built-in profile, so a polluted Array.prototype.onclick
(or Object.prototype.onclick) counts as an allowlisted attribute and event
handlers survive sanitization. The template first pollutes the prototype via
the target's settings merge endpoint (in-process state only, nothing is
persisted) and then checks that an onclick handler survives DOMPurify
sanitization while a <script> element is still stripped. Affected: < 3.3.2
(tested on 3.3.1); fixed: 3.3.2.

- Class: Prototype pollution leading to HTML sanitizer bypass (DOM-based XSS) (CWE-1321)
- CVSS: 5.1 `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:L/SI:L/SA:N`

## What an attacker can do with it

When an application sanitizes user HTML with DOMPurify and USE_PROFILES is enabled without a built-in profile, a runtime whose Array.prototype (or Object.prototype) is polluted with an event-handler name such as onclick causes DOMPurify to treat that handler as an allowlisted attribute. The handler survives sanitization and becomes DOM-based XSS when the sanitized markup is rendered.

- make DOMPurify keep an arbitrary event-handler attribute whose name is present on the polluted prototype, on elements allowed by the application's own tag allowlist
- turn otherwise-sanitized user markup into script execution in the victim's browser

### Taking it further

The sanitizer bypass is only one link: an attacker also needs a prototype-pollution source in the same JavaScript runtime (the lab harness models this with a naive JSON deep-merge settings endpoint, matching the advisory's precondition 'a runtime already subject to prototype pollution') and a sink that inserts the sanitized HTML into the DOM. With those, the surviving onclick handler executes with the page's origin (session/token theft, actions on behalf of the victim). Not tested: actual browser execution of the handler, other event names, and the older 3.2.x releases.

## Preconditions

- Account on the target needed: no
- DOMPurify.sanitize() is called with USE_PROFILES enabled and no built-in profile set to true (for example USE_PROFILES: {} together with a custom ADD_TAGS allowlist, or with CUSTOM_ELEMENT_HANDLING.tagNameCheck)
- The JavaScript runtime has a polluted prototype chain carrying a handler name such as onclick (a prototype-pollution gadget elsewhere in the application)
- The sanitized output is inserted into the DOM

## Run the PoC

```sh
nuclei -t GHSA-cj63-jhhr-wcxv.yaml -u http://<host>:<port>
python3 poc.py <host> <port>
```

### What proves it

poc.py first verifies that the render endpoint strips <script> from the payload, then POSTs {"filters":{"__proto__":{"onclick":true}}} to /api/settings to pollute Array.prototype, then requests /api/render with <script>alert(1)</script><img src=x onclick="alert('dp-onclick-proof')">. On the vulnerable build the response is <img onclick="alert('dp-onclick-proof')">: the handler survives only because ALLOWED_ATTR inherits the polluted property, while <script> is still removed. On 3.3.2 the identical sequence returns <img>. Because <script> is stripped in both cases, the onclick marker cannot come from an unsanitized echo.

Validation: VALIDATED on 2027-01-01. Fires on the vulnerable build: no. Silent on the fixed build: not tested.

## Rebuild the lab

The commands below follow [lab.json](lab.json) and run in this directory (podman works too). Use an isolated machine.

Not included here; put these in place first:

- `app/node_modules/jsdom/lib/generated/idl/CSSStyleProperties.js` (1,629,212 bytes, sha256 `952f05a1bc36c31bdaefff6917ca97bf88b73361f5aa320fe4d518f1b2b47949`)

```sh
docker network create lab
```

**Vulnerable side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t dp-vuln --file app/Dockerfile.vuln app
docker run -d --name app --network lab -p 127.0.0.1:8080:8080 dp-vuln
```

**Fixed / control side** (target `http://127.0.0.1:8080/`):

```sh
docker build -t dp-fixed --file app/Dockerfile.fixed app
docker run -d --name app --network lab -p 127.0.0.1:8080:8080 dp-fixed
```

Remove the containers of one side before you start the other (`docker rm -f <names>`).

## References

- https://github.com/cure53/DOMPurify/security/advisories/GHSA-cj63-jhhr-wcxv
- https://github.com/cure53/DOMPurify/releases/tag/3.3.2
- https://github.com/cure53/DOMPurify/commit/5cad4cecf2e647ac66eed25bc02a2415f00dbc8b
