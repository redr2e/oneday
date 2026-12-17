# apache-modmime-pathinfo-source-disclosure

Configuration-gated Apache httpd 2.4 script source disclosure (`ModMimeUsePathInfo On` +
`AcceptPathInfo On` + `AddHandler`/`AddType` script mapping). No official nuclei template
covers it (checked 2026-12-17). Source research: Claudio's `apache/` notes
(`findings/pathinfo-mime-handler-confusion`), lab-confirmed on 2.4.72.

| Log | Build tested | Headline |
|---|---|---|
| [LOG-2026-12-17.md](LOG-2026-12-17.md) | httpd 2.4.72 (lab build) | CONFIRMED: MATCH on 3 vulnerable configs, NO MATCH on default / SetHandler / no AcceptPathInfo |
