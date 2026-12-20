# oneday

Lab-validated nuclei templates for an external scanner that already runs the official
[projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates).
Everything here adds detection the official set lacks:

- `CVE-*/` - 1-day templates for CVEs with no official template, each with its research log.
- `extended/` and `CVE-*/<ID>-<what>.yaml` - checks that go beyond an official template
  (other routes, payload-free proof, post-patch residuals) or non-CVE findings. They run
  alongside the official template, never instead of it.
- `libraries/` - harnesses for library CVEs.
- `submissions/` - PoCs submitted by pull request (see below).

Every template matched a vulnerable lab build and did not match the fixed one before it
landed here. Templates are for authorized use only: running one against any asset needs
that asset's scope.

## Submitting a PoC

Open a pull request that adds your file(s) under `submissions/`, any language, any layout.
In the PR description, a line or two is enough: what it does and, if you know it, the CVE.
Optional: a `budget: $25` line (research spend; default $25).

Foundry picks the PR up within a few minutes and does the rest: identifies the product,
CVE and affected/fixed versions; reviews every file for malware or fakes before anything
runs; runs a usable PoC only in an isolated lab with no internet access; converts it into a
nuclei template and validates it on vulnerable and fixed builds; writes the log. The result
comes back as a PR comment and a label (`oneday:validated`, `oneday:rejected`,
`oneday:failed`, `oneday:covered`, `oneday:needs-windows-lab`). A validated template is
committed here with credit to you.

Rules: no GitHub Actions in this repository; do not include credentials, tokens or
client data; PoCs that need a Windows-only target are queued for manual lab work.

## Templates

| Date | ID | Repo | Status | Template |
|---|---|---|---|---|
| 2026-12-16 | [CVE-2026-149355](CVE-2026-149355/README.md) | shopware/shopware | UNVERIFIED | - |
| 2026-12-16 | [CVE-2026-149355](CVE-2026-149355/README.md) | shopware/shopware | VALIDATED | [CVE-2026-149355.yaml](CVE-2026-149355/CVE-2026-149355.yaml) |
| 2026-12-16 | [CVE-2026-152867](libraries/dompdf/CVE-2026-152867/) | dompdf/dompdf (library; apps: -) | UNVERIFIED | - |
| 2026-12-16 | [CVE-2026-152867](libraries/dompdf/CVE-2026-152867/) | dompdf/dompdf (library; apps: -) | VALIDATED | [harness](libraries/dompdf/CVE-2026-152867/CVE-2026-152867-harness.yaml) |
| 2026-12-16 | [CVE-2026-149431](CVE-2026-149431/README.md) | siyuan-note/siyuan (app) | BLOCKED | - |
| 2026-12-16 | [CVE-2026-65637](CVE-2026-65637/README.md) | apache/tomcat (app) | VALIDATED | [CVE-2026-65637.yaml](CVE-2026-65637/CVE-2026-65637.yaml) |
| 2026-12-17 | [CVE-2026-146801](CVE-2026-146801/README.md) | templaza/tz_portfolio (app) | VALIDATED | [CVE-2026-146801.yaml](CVE-2026-146801/CVE-2026-146801.yaml) |
| 2026-12-17 | [CVE-2026-154382](CVE-2026-154382/README.md) | langhuihui/monibuca (app) | VALIDATED | [CVE-2026-154382.yaml](CVE-2026-154382/CVE-2026-154382.yaml) |
| 2026-12-17 | [CVE-2026-135912](CVE-2026-135912/README.md) | apache/cxf (app) | VALIDATED | [CVE-2026-135912.yaml](CVE-2026-135912/CVE-2026-135912.yaml) |
| 2026-12-17 | [CVE-2026-151884](CVE-2026-151884/README.md) | BaaRai/ARTEX (app) | VALIDATED | [CVE-2026-151884.yaml](CVE-2026-151884/CVE-2026-151884.yaml) |
| 2026-12-17 | [CVE-2026-151754](CVE-2026-151754/README.md) | mandiant/Vulnerability-Disclosures (app) | BLOCKED | - |
| 2026-12-17 | [CVE-2026-135912](CVE-2026-135912/README.md) | apache/cxf (app) | RELEASED | [CVE-2026-135912.yaml](CVE-2026-135912/CVE-2026-135912.yaml) |
| 2026-12-17 | [CVE-2026-146801](CVE-2026-146801/README.md) | templaza/tz_portfolio (app) | RELEASED | [CVE-2026-146801.yaml](CVE-2026-146801/CVE-2026-146801.yaml) |
| 2026-12-17 | [CVE-2026-149355](CVE-2026-149355/README.md) | shopware/shopware (app) | RELEASED | [CVE-2026-149355.yaml](CVE-2026-149355/CVE-2026-149355.yaml) |
| 2026-12-17 | [CVE-2026-151884](CVE-2026-151884/README.md) | BaaRai/ARTEX (app) | HELD | - |
| 2026-12-17 | [CVE-2026-154382](CVE-2026-154382/README.md) | langhuihui/monibuca (app) | RELEASED | [CVE-2026-154382.yaml](CVE-2026-154382/CVE-2026-154382.yaml) |
| 2026-12-17 | [CVE-2026-65637](CVE-2026-65637/README.md) | apache/tomcat (app) | RELEASED | [CVE-2026-65637.yaml](CVE-2026-65637/CVE-2026-65637.yaml) |
| 2026-12-17 | [CVE-2026-151884](CVE-2026-151884/README.md) | BaaRai/ARTEX (app) | VALIDATED (release pending) | - |
| 2026-12-17 | [CVE-2023-46604](CVE-2023-46604/README.md) | apache/activemq (app) | RELEASED | [CVE-2023-46604.yaml](CVE-2023-46604/CVE-2023-46604.yaml) |
| 2026-12-17 | [CVE-2026-130526](CVE-2026-130526/README.md) | closed source (closed) | RELEASED | [CVE-2026-130526.yaml](CVE-2026-130526/CVE-2026-130526.yaml) |
| 2026-12-17 | [CVE-2023-46604](CVE-2023-46604/README.md) | apache/activemq (app) | WITHDRAWN (duplicate of nuclei-templates javascript/cves/2023/CVE-2023-46604.yaml) | - |
| 2026-12-17 | [apache-modmime-pathinfo-source-disclosure](extended/apache-modmime-pathinfo-source-disclosure/README.md) | apache/httpd (extended, config-gated) | VALIDATED | [template](extended/apache-modmime-pathinfo-source-disclosure/apache-modmime-pathinfo-source-disclosure.yaml) |
| 2026-12-17 | [CVE-2026-23918](CVE-2026-23918/README.md) | closed source (closed) | RELEASED | [CVE-2026-23918.yaml](CVE-2026-23918/CVE-2026-23918.yaml) |
| 2026-12-17 | [CVE-2026-142748](CVE-2026-142748/README.md) | microsoft/iis (extended, own research) | VALIDATED | [approots](CVE-2026-142748/CVE-2026-142748-approots.yaml), [page](CVE-2026-142748/CVE-2026-142748-page.yaml) |
| 2026-12-17 | [CVE-2026-105519](CVE-2026-105519/README.md) | microsoft/iis (extended, own research) | VALIDATED | [fileread](CVE-2026-105519/CVE-2026-105519-fileread.yaml) |
| 2026-12-17 | [CVE-2026-149330](CVE-2026-149330/README.md) | closed source (closed) | RELEASED | [CVE-2026-149330.yaml](CVE-2026-149330/CVE-2026-149330.yaml) |
| 2026-12-17 | [CVE-2026-149334](CVE-2026-149334/README.md) | closed source (closed) | DRAFT | [draft](CVE-2026-149334/CVE-2026-149334.draft.yaml) |
| 2026-12-17 | [CVE-2026-146805](CVE-2026-146805/README.md) | closed source (closed) | RELEASED | [CVE-2026-146805.yaml](CVE-2026-146805/CVE-2026-146805.yaml) |
| 2026-12-17 | [CVE-2026-146807](CVE-2026-146807/README.md) | closed source (closed) | DRAFT | [draft](CVE-2026-146807/CVE-2026-146807.draft.yaml) |
| 2026-12-17 | [CVE-2026-135352](CVE-2026-135352/README.md) | microsoft/msquic (app) | BLOCKED | - |
| 2026-12-18 | [CVE-2026-149344](CVE-2026-149344/README.md) | closed source (closed) | RELEASED | [CVE-2026-149344.yaml](CVE-2026-149344/CVE-2026-149344.yaml) |
| 2026-12-18 | [CVE-2026-150117](CVE-2026-150117/README.md) | closed source (closed) | RELEASED | [CVE-2026-150117.yaml](CVE-2026-150117/CVE-2026-150117.yaml) |
| 2026-12-18 | [CVE-2025-57870](CVE-2025-57870/README.md) | closed source (closed) | DRAFT | [draft](CVE-2025-57870/CVE-2025-57870.draft.yaml) |
| 2026-12-18 | [CVE-2026-125883](CVE-2026-125883/README.md) | Oracle-Security/CVEs (app) | BLOCKED | - |
| 2026-12-18 | [CVE-2026-125881](CVE-2026-125881/README.md) | closed source (closed) | DRAFT | [draft](CVE-2026-125881/CVE-2026-125881.draft.yaml) |
| 2026-12-18 | [CVE-2026-150577](CVE-2026-150577/README.md) | closed source (closed) | RELEASED | [CVE-2026-150577.yaml](CVE-2026-150577/CVE-2026-150577.yaml) |
| 2026-12-18 | [CVE-2026-150543](CVE-2026-150543/README.md) | closed source (closed) | RELEASED | [CVE-2026-150543.yaml](CVE-2026-150543/CVE-2026-150543.yaml) |
| 2026-12-18 | [CVE-2026-146778](CVE-2026-146778/README.md) | closed source (closed) | DRAFT | [draft](CVE-2026-146778/CVE-2026-146778.draft.yaml) |
| 2026-12-19 | [CVE-2026-44573](CVE-2026-44573/README.md) | vercel/next.js (app) | RELEASED | [CVE-2026-44573.yaml](CVE-2026-44573/CVE-2026-44573.yaml) |
| 2026-12-19 | [CVE-2026-132058](CVE-2026-132058/README.md) | closed source (closed) | DRAFT (harness only, not genuine Perfex) | [draft](CVE-2026-132058/CVE-2026-132058.draft.yaml) |
| 2026-12-19 | [CVE-2026-155119](CVE-2026-155119/README.md) | closed source (closed) | DRAFT | [draft](CVE-2026-155119/CVE-2026-155119.draft.yaml) |
| 2026-12-19 | [CVE-2026-155121](CVE-2026-155121/README.md) | closed source (closed) | DRAFT | [draft](CVE-2026-155121/CVE-2026-155121.draft.yaml) |
| 2026-12-19 | [CVE-2026-122186](CVE-2026-122186/README.md) | closed source (closed) | BLOCKED | - |
| 2026-12-19 | [CVE-2026-125148](CVE-2026-125148/README.md) | closed source (closed) | BLOCKED | - |
| 2026-12-19 | [CVE-2026-116716](CVE-2026-116716/README.md) | closed source (closed) | BLOCKED | - |
| 2026-12-19 | [CVE-2026-143945](CVE-2026-143945/README.md) | closed source (closed) | BLOCKED | - |
| 2026-12-20 | [CVE-2026-133146](CVE-2026-133146/README.md) | closed source (closed) | RELEASED | [CVE-2026-133146.yaml](CVE-2026-133146/CVE-2026-133146.yaml) |
| 2026-12-20 | [CVE-2026-148754](CVE-2026-148754/README.md) | closed source (closed) | RELEASED | [CVE-2026-148754.yaml](CVE-2026-148754/CVE-2026-148754.yaml) |
| 2026-12-20 | [CVE-2026-150091](CVE-2026-150091/README.md) | vert-x3/vertx-web (app) | RELEASED | [CVE-2026-150091.yaml](CVE-2026-150091/CVE-2026-150091.yaml) |
| 2026-12-20 | [CVE-2026-146792](CVE-2026-146792/README.md) | closed source (closed) | RELEASED | [CVE-2026-146792.yaml](CVE-2026-146792/CVE-2026-146792.yaml) |
| 2026-12-20 | [CVE-2026-144191](CVE-2026-144191/README.md) | closed source (closed) | DRAFT | [draft](CVE-2026-144191/CVE-2026-144191.draft.yaml) |
| 2026-12-20 | [CVE-2026-153354](CVE-2026-153354/README.md) | closed source (closed) | RELEASED | [CVE-2026-153354.yaml](CVE-2026-153354/CVE-2026-153354.yaml) |
