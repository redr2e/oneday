# GHSA-cg2g-xh64-v4q7 — DOMPurify SAFE_FOR_TEMPLATES bypass in attached shadow roots

## Summary

DOMPurify's `SAFE_FOR_TEMPLATES` option is supposed to remove template-engine
expressions (`{{...}}`, `<%...%>`, `${...}`) so sanitized markup cannot be
evaluated by a downstream template engine. Between 3.4.4 and 3.4.16, when
DOMPurify is called in a DOM-returning mode (`IN_PLACE: true`, `RETURN_DOM: true`
or `RETURN_DOM_FRAGMENT: true`) on a DOM node that carries an **attached shadow
root**, the text inside that shadow root is scrubbed only per text node. An
expression split into individually harmless fragments by a disallowed separator
element (`$` `<object>` `{expr}`) re-forms when the separator is removed, and
the post-walk normalize-and-rescrub safety net never enters shadow trees, so
the completed expression is returned to the caller. If the application then
feeds that shadow-root text to a template engine (Vue/Angular/Handlebars-style
interpolation, or server-side template evaluation), the attacker-chosen
expression is evaluated — XSS in the client-side case, template injection in
the server-side case. Fixed in 3.4.17 by scrubbing each shadow-root fragment in
`_sanitizeShadowDOM` (CVE-2026-116804, CWE-79, CVSS 4.0 low / requires
non-default config and user interaction).

## Package

| | |
|---|---|
| Ecosystem | npm |
| Package | `dompurify` |
| Repository | `cure53/DOMPurify` |
| Affected | `>= 3.4.4, <= 3.4.16` (advisory-confirmed range) |
| Fixed | `3.4.17` |
| Fix commit | `a77a3e78b59f72fa4d1c83f22e121ad9cc7d3575` — "release: 3.4.17 (#1672)" (PR #1672) |
| Parent / vulnerable release | `b9b9d80` — tag `3.4.16` |
| CVE | CVE-2026-116804 |
| Advisory | https://github.com/cure53/DOMPurify/security/advisories/GHSA-cg2g-xh64-v4q7 |

Lower bound 3.4.4: the release that introduced both the attached-shadow-root
sanitization pass (`_sanitizeAttachedShadowRoots`) and the
`_scrubTemplateExpressions` safety net. 3.4.8 added `<template>.content`
recursion to the safety net but still no shadow-root recursion.

## Sink

Public API (any DOM-returning call form):

```ts
DOMPurify.sanitize(
  dirty: string | Node,
  cfg?: { IN_PLACE?: boolean, RETURN_DOM?: boolean, RETURN_DOM_FRAGMENT?: boolean,
          SAFE_FOR_TEMPLATES?: boolean, ... }
): string | Node | DocumentFragment
```

The vulnerable path in 3.4.16 (`src/purify.ts`):

1. `DOMPurify.sanitize(hostNode, {IN_PLACE: true, SAFE_FOR_TEMPLATES: true})`
   (or `RETURN_DOM` / `RETURN_DOM_FRAGMENT` on a node whose shadow root was
   cloned by `importNode(dirty, true)`, which only happens for shadow roots
   attached with `clonable: true`).
2. `_sanitizeAttachedShadowRoots(root)` → `_sanitizeShadowDOM(fragment)` walks
   the shadow root with a NodeIterator and calls `_sanitizeElements` on each
   node. `_sanitizeElements` (line ~2246) strips template expressions **per text
   node** — each fragment (`$`, `{expr}`) matches nothing, so it survives.
3. The disallowed separator element is removed with `KEEP_CONTENT` semantics,
   leaving the fragments as adjacent text nodes.
4. The post-walk safety net `_scrubTemplateExpressions(node)` (line ~1717) does
   `node.normalize()` + a NodeIterator re-strip, and recurses into
   `querySelectorAll('template')` content — but **never** into an attached
   shadow root: `normalize()` does not merge text across the shadow boundary
   and NodeIterator does not descend into shadow trees.
5. `_sanitizeShadowDOM` (line ~2710) had no post-walk normalize+rescrub at all.

Minimal vulnerable snippet (JavaScript, browser or jsdom):

```js
const host = document.createElement('div');
const root = host.attachShadow({ mode: 'open' });

root.appendChild(document.createTextNode('$'));
root.appendChild(document.createElement('object'));          // disallowed tag = separator
root.appendChild(document.createTextNode('{alert(document.domain)}'));

DOMPurify.sanitize(host, { IN_PLACE: true, SAFE_FOR_TEMPLATES: true });

host.shadowRoot.normalize();          // what a serializer/template pass does
host.shadowRoot.innerHTML;            // 3.4.16: "${alert(document.domain)}"  <-- survives
                                      // 3.4.17: " "
```

The fix (3.4.17) adds to the end of `_sanitizeShadowDOM`, before the
`afterSanitizeShadowDOM` hook:

```ts
if (SAFE_FOR_TEMPLATES) {
  _scrubOwnCharacterData(fragment as unknown as Element);   // normalize() + re-strip
}
```

## Preconditions

All of the following must hold; the defaults are safe.

| Condition | Default | Needed for the bug |
|---|---|---|
| `SAFE_FOR_TEMPLATES: true` | `false` | **yes** — without it no expression scrubbing happens at all, and there is no bypass to speak of |
| DOM-returning mode: `IN_PLACE: true`, `RETURN_DOM: true` or `RETURN_DOM_FRAGMENT: true` | all `false` (string output) | **yes** — the string path ends with `_stripTemplateExpressions(serializedHTML)` on the whole serialized string, and a string input can never produce an attached shadow root |
| Input is a **DOM node** (not a string) | — | **yes** — DOMPurify's own parser ignores declarative shadow roots, so string input never contains an attached shadow root |
| The node carries an **attached (open) shadow root** | — | **yes** — either the app called `attachShadow()` itself, or the shadow root was attached with `clonable: true` and survives `importNode(dirty, true)`; a closed shadow root is invisible to DOMPurify but also to the app's own script, so it is not a template-injection vector |
| Attacker controls the shadow root's text nodes and the disallowed separator element between them | — | **yes** |
| Application later evaluates the shadow-root text as a template (or serializes it into one) | — | **yes** — DOMPurify itself never evaluates the expression; it is the downstream template engine that turns it into XSS / template injection |

Runtime: any DOM implementation with shadow DOM support (browser, jsdom ≥ 16).
The bug is entirely inside DOMPurify; the DOM engine only needs `attachShadow`,
`normalize()` and a NodeIterator that does not enter shadow trees (per spec).

Not affected: string-in / string-out `DOMPurify.sanitize(html, {SAFE_FOR_TEMPLATES: true})`
(the normal server-side pattern); `RETURN_DOM` on a node without shadow roots;
`<template>` content (recursed into since 3.4.8 and scrubbed by the safety net).

## Spotting it in an app

Grep / semgrep patterns (any one of the first two plus a shadow root is the
signal; all three together is the bug):

```text
# the option that makes the scrubber matter
SAFE_FOR_TEMPLATES\s*[:=]\s*true

# the DOM-returning modes that expose the post-walk gap
(IN_PLACE|RETURN_DOM|RETURN_DOM_FRAGMENT)\s*[:=]\s*true

# the surface that the safety net cannot reach
\.attachShadow\s*\(
attachShadow\(\s*\{[^}]*clonable\s*:\s*true
shadowRoot\.(innerHTML|textContent)
```

Semgrep-ish shape to look for: a call `DOMPurify.sanitize(<node>, { ... })` where
the config object (or a spread config from the caller) contains both
`SAFE_FOR_TEMPLATES: true` and one of `IN_PLACE` / `RETURN_DOM` /
`RETURN_DOM_FRAGMENT`, and the node passed in is a host element with an attached
shadow root.

Lockfile lines that indicate an affected version:

```text
# package-lock.json (npm)
"node_modules/dompurify": { "version": "3.4.16" }        # 3.4.4 .. 3.4.16 all affected
# pnpm-lock.yaml
dompurify@3.4.16:
# yarn.lock
dompurify@^3.4.0:
  version "3.4.16"
```

Also watch vendored copies (`*/lib/dompurify/purify.es.mjs`, `purify.js`,
`DOMPurify.js`): the version is in the banner comment
`/*! @license DOMPurify 3.4.16 | ... */`.

Fix check: `dompurify` ≥ 3.4.17, or a source tree containing
`_scrubOwnCharacterData` called from `_sanitizeShadowDOM`.

## Payloads

One working payload shape, and the reason it is the only one:

```html
$<object>{7*7}
```

* `$` and `{7*7}` are separate text nodes; `<object>` is not in DOMPurify's
  default tag allow-list, so it is removed and the fragments become adjacent.
* Serialized / `textContent` / `normalize()` view: `${7*7}` — a complete
  template-literal expression that Vue/JS template literals/`new Function`
  style engines evaluate.
* Use anything harmless as the expression body. `${7*7}` is enough as a
  marker; `${alert(document.domain)}` is the advisory's example. In a
  server-side template context the expression is evaluated with the template
  engine's privileges (SSTI), in a client-side context it is XSS.

What does **not** work (per-node strip catches it before merging):

| Delimiter | Regex (3.4.16 `src/regexp.ts`) | Splittable? |
|---|---|---|
| `${...}` | `TMPLIT_EXPR = /\${[\w\W]*/g` | **yes** — `$` and `{...}` each match nothing |
| `{{...}}` | `MUSTACHE_EXPR = /{{[\w\W]*\|^[\w\W]*}}/g` | no — `{{` alone matches the first alternative, `}}`-terminated fragments match the second |
| `<%...%>` | `ERB_EXPR = /<%[\w\W]*\|^[\w\W]*%>/g` | no — `<%` matches the first alternative, `%>`-terminated fragments match the second |

Variations that also work in principle: more than one separator element
(`$<object></object>{7*7}`), a separator with children (children are hoisted),
any disallowed element (`<iframe>`, `<math>`… anything outside the allow-list)
as the separator, and the same split inside a nested shadow root or inside a
shadow root nested in `<template>.content`.

What the attacker gets: a template expression that survives sanitization.
Impact depends on what the app does with the shadow root afterwards —
client-side interpolation of the sanitized fragment ⇒ XSS in the page origin;
server-side template rendering of the same text ⇒ server-side template
injection. With `SAFE_FOR_TEMPLATES` off (the default) the expression is not
scrubbed anyway, so this only matters for apps that turned the option on
specifically to be able to interpolate sanitized markup safely.

## Harness

`harness/` is a Node 22 + jsdom 26 image installing `dompurify@${VERSION}`.
`server.js` models the careless SSR component renderer from the advisory:

* `GET /` — liveness banner with the installed DOMPurify version.
* `POST /render`, form field `html` — the value is written into a light-DOM
  child of a host element **and** into the host's attached shadow root
  (`attachShadow({mode:'open'})`), then
  `DOMPurify.sanitize(host, { IN_PLACE: true, SAFE_FOR_TEMPLATES: true })`,
  and the result is serialized as declarative shadow DOM
  (`<template shadowrootmode="open">…</template>`) plus a light-DOM control div.

Rebuild / run with `lab.json` (paths relative to this work directory):

```
lab build h-vuln  harness --build-arg VERSION=3.4.16
lab build h-fixed harness --build-arg VERSION=3.4.17
lab run   h-vuln  h-vuln  --port 8080
lab run   h-fixed h-fixed --port 8080
lab nuclei GHSA-cg2g-xh64-v4q7-harness.yaml http://127.0.0.1:<vuln port>    # MATCH
lab nuclei GHSA-cg2g-xh64-v4q7-harness.yaml http://127.0.0.1:<fixed port>   # NO MATCH
```

Observed:

| build | `<template shadowrootmode="open">` content | light-DOM control |
|---|---|---|
| 3.4.16 | `${7*7}` | ` ` (scrubbed) |
| 3.4.17 | ` ` (scrubbed) | ` ` (scrubbed) |

`poc/` holds the payload (`payload.html`), the raw request (`requests.md`), the
exact a raw HTTP client call, and a standalone JS repro (`vulnerable-snippet.js`, run
in the 3.4.16 container: `shadow innerHTML : ${alert(document.domain)}`,
`light innerHTML :` scrubbed).

## Downstream apps assessed

| App | Stars | Library version | Reachable? | Auth | Status |
|---|---|---|---|---|---|
| `modstart-lib/aigcpanel` (`src/lib/sanitize.ts`) | 5963 | bundled `dompurify` (npm, Electron client) | no — `SAFE_FOR_TEMPLATES: true` but **string** input and no `IN_PLACE`/`RETURN_DOM`, so the shadow-root surface is never used | n/a | not affected |
| `grafana/grafana-pathfinder-app` (`src/security/html-sanitizer.ts`) | 25 | bundled `dompurify` | no — config pins `SAFE_FOR_TEMPLATES: false`, `IN_PLACE: false`, `RETURN_DOM: false` | n/a | not affected |
| `odoo/odoo` (`addons/html_editor/.../sanitize_plugin.js`) | 56785 | bundled DOMPurify (browser asset) | no — uses `IN_PLACE: true` but never sets `SAFE_FOR_TEMPLATES` (GitHub code search → 0 hits); with the option off there is nothing to bypass | n/a | not affected |
| `cure53/DOMPurify` itself (`README.md`, `scripts/benchmark.js`, `website/index.html`) | 17620 | — | n/a | n/a | reference |

No application was found that calls the sink with request-controlled data in the
vulnerable configuration. This is expected: the bug needs `SAFE_FOR_TEMPLATES`
(a non-default option) *and* a DOM node carrying an attached shadow root *and* a
downstream template evaluation of shadow text. Client-side rich-text editors
(the usual `IN_PLACE` users, e.g. Odoo) leave `SAFE_FOR_TEMPLATES` off, and
server-side sanitizers (the usual `SAFE_FOR_TEMPLATES` users, e.g. aigcpanel)
pass strings. No downstream template was written.

## Not yet tried

* `RETURN_DOM` / `RETURN_DOM_FRAGMENT` with a `clonable: true` shadow root:
  only the `IN_PLACE` surface was validated end-to-end (jsdom's support for the
  `clonable` option was not checked). The code path is the same
  (`_sanitizeAttachedShadowRoots` → `_sanitizeShadowDOM`), so the same payload
  should work wherever `importNode(dirty, true)` copies the shadow root.
* Splitting across several separators, across a nested shadow root, or across a
  shadow root inside `<template>.content` (only the flat case was exercised).
* Whether any real application both enables `SAFE_FOR_TEMPLATES` and feeds
  shadow-root text to a template engine (e.g. a web-component SSR framework
  using DOMPurify on server-built shadow DOM). A targeted search for
  `attachShadow` + `DOMPurify.sanitize` in the same file would be the next step.
* Whether a declarative-shadow-DOM polyfill (`<template shadowrootmode>`
  upgraded to a real attached shadow root before sanitizing) makes ordinary
  HTML input reach the sink — that would be the realistic attacker path for
  server-side apps.
