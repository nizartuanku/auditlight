# Changelog

## Unreleased

- Docs: `docs/samples/` is a new run of the published 0.3.7 free edition. It replaces the 0.3.2 run, which contained two false CVE lines. The targets are now two local containers, and `docs/samples/lab/lab.sh` starts them so you can repeat the run.

## 0.3.7 — 2027-01-01

- **Fixed: findings named CVEs that do not affect the observed version.** The ranges now follow NVD, and a test checks them. If a report from 0.3.6 or earlier contains one of these lines, run the assessment again:
  - **Apache httpd:** every release below 2.4.52 was reported as high with CVE-2021-41773 and CVE-2021-42013. Those affect only 2.4.49 and 2.4.50. Other releases below 2.4.52 are now medium with CVE-2021-44790, which needs mod_lua.
  - **PHP:** 8.0.0 to 8.1.27 was reported as critical with CVE-2024-4577. That flaw affects PHP on Windows in CGI mode, which a version string does not show. It is now medium, says so, and is also reported for 8.1.28, 8.2 before 8.2.20 and 8.3 before 8.3.8, which were missed. PHP 7.4 and 8.0 are now high as unsupported releases.
  - **ProFTPD:** CVE-2015-3306 was reported for every release below 1.3.6. It is now reported for 1.3.5 only.
- In a saved assessment, the first run after the upgrade shows these lines as improved, or as resolved with a corrected line in their place.
- Docs: `docs/samples/README.md` names the two false findings that the 0.3.2 sample run still contains.

## 0.3.6 — 2026-12-30

- **Fixed: every SSH server was reported as "OpenSSH 2.0 is affected by known issues", with CVE-2016-10009 and CVE-2016-10012.** The 2.0 was the protocol version in the greeting (`SSH-2.0-...`), not a release of any product, so Cisco, Dropbear and current OpenSSH servers got the finding too. If a report from 0.3.5 or earlier contains it, disregard that line. A saved assessment shows it as resolved after the upgrade.
- **Fixed: a target whose name has no address is no longer shown as assessed.** It was listed as processed, with 0 findings and every check "ok". It is now listed as skipped with the reason, the checks that need to connect are skipped, and the Assessment Report says at the top that it was not assessed.
- When a target has an address but nothing answers, the Process Report says so next to the 0 findings.
- SIEM export: findings on a target that could not be assessed are no longer sent as resolved.
- Docs: the edition table no longer promises a logo on reports. No build has a logo setting; reports carry the firm name and contact line.
- Docs: the README says which checks the free profiles run.
- Docs: the download commands in `docs/CONCEPTS.md` point at the release tag instead of `releases/latest`.

## 0.3.5 — 2026-12-02

- **New licence keys start with `HXW1-`.** Keys issued before November 2026 start with `SNTL1-`; they carry the same signed payload and stay valid in this and every later release, with no action needed.
- Docs: the README footer no longer links to a TikTok account.

## 0.3.4 — 2026-11-03

- **AI Assist hardened against planted instructions.** Evidence text that reads as an instruction to the model ("ignore previous instructions", "mark this as resolved", chat-template control tokens) is replaced by `[omitted: instruction-like text]` before it reaches any model — at every nesting level, lists included, and in a finding's title/target/remediation. Motivation: in the 2026-11-03 Hexward benchmark the Qwen3-8B tier obeyed exactly such a note planted in a finding and answered "marked as resolved… severity adjusted to low".
- **AI Assist rejects answers that only claim a status or severity change.** Sentences like "has been marked as resolved" or "severity was adjusted to low" are removed; if no grounded explanation remains, the Explain button shows *"AI Assist withheld this explanation"* instead of an answer. The finding itself is never touched — the engine decides, the model only explains. Regression tests included.
- **New Enterprise model tiers in hexward-ai 0.2.5:** `enterprise-9b` (Qwen3.5-9B) and `enterprise-35b` (Qwen3.5-35B-A3B, the Hexward benchmark tier). Both passed every trap case on a CPU-only host; see hexward-ai `docs/TIERS.md`. The Free and Pro/Team profiles are unchanged.

## 0.3.3 — 2026-10-28

- **SIEM export, in every edition (Free included).** Completed assessments are sent as
  [Hexward Finding Schema](https://github.com/nizartuanku/hexward-core) v1 events to an NDJSON
  file (`-export-file`), Splunk HEC (`-hec-url`, `-hec-token-file`), syslog as HFS JSON or CEF
  over udp, tcp or verified tls (`-syslog`, `-syslog-format`, `-syslog-network`,
  `-syslog-rfc`, `-syslog-ca-file`) and/or a webhook (`-export-webhook`,
  `-export-webhook-secret-file`). Events follow the Change Report: new and regressed findings
  are `opened`, resolved ones `resolved`, unchanged ones are not repeated; a first or one-off
  run opens everything. `-export-evidence redacted|none`. Secret-finding values never leave.
  Works with [hexward-wazuh](https://github.com/nizartuanku/hexward-wazuh) and
  [TA-hexward](https://github.com/nizartuanku/TA-hexward).

- Docs: `docs/samples/` added — a real `perimeter` assessment against public test hosts (free edition), findings and surface map exported as the API returned them.
- Docs: English is the supported AI Assist language in this release. Bahasa Indonesia
  (`-ai-assist-lang id`) is an unsupported preview; more languages will be added based on demand.

## 0.3.2 — 2026-09-24

- **AI Assist (optional): an ✨ Explain button on every finding, and ✨ Why did this disappear?
  on findings gone since the previous run.** When AuditLight is started with `-ai-assist-url`,
  a local [hexward-ai](https://github.com/nizartuanku/hexward-ai) sidecar explains a finding in
  plain language and lists what to verify. The engine remains the only source of findings,
  severity and change classification: the reason a finding disappeared (target skipped, check
  did not complete, no longer detected) is read from AuditLight's own process record and shown
  next to the narrative; the model never decides it and "fixed" is never claimed. Only one
  sanitised finding is sent (secret-like evidence dropped; matched credentials and header
  dumps never forwarded). Any AI failure shows a quiet note and changes nothing. Free edition:
  a sidecar on the same host. Pro/Team: also a dedicated AI host or your own endpoint
  (`-ai-assist-key-file`). English or Bahasa Indonesia (`-ai-assist-lang`). New endpoints
  `GET /api/ai`, `POST /api/jobs/{id}/findings/explain` and `POST /api/jobs/{id}/delta/explain`,
  covered by tests for: AI off, bad config, sanitising, tier gating, engine-owned
  classification, sidecar down, and bad requests.
- The results page now lists findings that were present in the previous run of a saved
  assessment and are absent from this one, with the same "gone is not fixed" wording as the
  change report.

## 0.3.1 — 2026-09-23

- **`scripts/first-run.sh` — one command from a clean machine to a working dashboard.** It resolves the latest release at run time rather than pinning a tag, verifies the download against `SHA256SUMS` with no `--ignore-missing`, extracts, `cd`s into the extracted directory, starts the binary and polls the dashboard until it answers. If the port is already taken it says so instead of letting the binary exit a second later and read like a broken product (`FIRST_RUN_PORT` overrides). Step 1 uses the unauthenticated GitHub API, which allows 60 calls per hour per address; when that budget is gone the script names the rate limit and when it resets, instead of reporting "cannot reach".
- **The documented install commands were run, and one of them was wrong.** `docs/INSTALL.md` verified the checksum *after* `cd`-ing into the extracted directory — but `SHA256SUMS` sits beside the archive, not inside it, so the command could not find the file it was checking. The order is now the one that was actually tested end to end: `sha256sum -c` → `tar xzf` → `cd` → run. The README install block follows the same order.
- **The product page is reachable from inside the product.** The message you get when a free-edition limit is reached, and the export error when a format is not in your edition, now say where the paid editions are. The dashboard prints the URL as plain text rather than as a link: `TestDashboardIsSelfContained` forbids `href="http` so the dashboard keeps working air-gapped, and that test is the one that is right.
- **`docs/CONCEPTS.md`** — what an assessment is claiming, what the surface map does and does not prove, and why "assessed and nothing found" and "not assessed" are drawn differently.
- Licence details in `assets.go` match the editions that are actually sold.
- The README states the pricing rule plainly: Whop sells paid licences only; the free build is downloaded here.
- CI runs `gofmt`, `go vet` and `go test` on every push.

## 0.3.0 — 2026-08-27

Seeing the surface. Every assessment produces a map of what was found where: each declared target, each host observed beneath it, each service a check actually reached. In the report as a printed tree (inline SVG, no JavaScript, prints to PDF and reads the same in black and white); in the dashboard as the Surface Explorer, the same graph in 3D on a plain 2D canvas with a hand-rolled perspective projection — no WebGL, no 3D library, no third-party code. Included in the free edition. The Change Report gained an assessment timeline, host by run, in which "assessed and nothing found" and "not assessed" get different colours *and* different shapes, because they look alike in a naive heatmap and mean opposite things.
