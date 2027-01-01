# AuditLight

**Self-hosted security assessment and audit reporting — detection only.**

AuditLight runs a set of non-exploit security checks against assets you are authorised to
test, normalises every result into one finding model, and produces audit reports: what
actually ran, what was found, **what changed since last time**, and **what your surface
actually looks like**.

One static binary. No cloud, no database server, no container runtime, no agent, no
telemetry, and no special Linux distribution.

![AuditLight running an assessment and producing a report](docs/demo.gif)

**See the actual output** — [a real assessment, run and exported](docs/samples/): two public test hosts, scanned for real on the free edition, findings and surface map reported exactly as the API returned them.

---

## Why it exists

Running an assessment is not the hard part. Anyone can run six CLI tools. The hard part is
turning six different output formats into a document a client or an auditor will accept,
and doing it without accidentally taking production down.

Then, three months later, comes the harder part: proving the fixes held.

AuditLight does all of it. It runs the checks, writes the report, and tracks the assessment
over time.

## Three promises

**1. It never exploits.** AuditLight detects and audits. It does not attempt exploitation,
brute force, denial of service, or offensive fuzzing. This is a permanent product boundary,
not a default setting you can switch off — the orchestrator refuses intrusive arguments even
when passing them to an external tool.

**2. It works offline.** Every built-in check is implemented on the Go standard library.
The binary links no third-party module (its one dependency is Hexward's own
[hexward-core](https://github.com/nizartuanku/hexward-core) export module, itself standard
library only), so it runs on an air-gapped host, and the reports it
writes are self-contained HTML that open with no network access.

**3. Authorisation is enforced, not assumed.** No job starts without a recorded authorisation
statement, and that statement is printed in the report as evidence of due diligence. For
recurring assessments it also **expires**, so permission is something you renew rather than
something you clicked once.

---

## Install

```sh
sha256sum -c SHA256SUMS
tar xzf auditlight-free-0.3.6-linux-amd64.tar.gz
cd auditlight-0.3.6
./auditlight
```

Then open <http://127.0.0.1:8431>.

Tested on Ubuntu 24.04 / 22.04 LTS and Debian 12 (amd64). The RHEL family and Alpine are
best-effort. Linux only.

Build from source instead, if you prefer — there is nothing to fetch:

```sh
go build ./cmd/auditlight
```

## Use

1. **Scope** — pick a profile and list the hosts, domains or URLs to assess. An optional
   scope guard skips anything outside the domains or CIDRs you declare, and records why.
2. **Authorise** — give an operator name, accept the authorisation statement, and re-enter
   the target list. Typing them a second time is what turns a reflex click into a
   deliberate act.
3. **Assess** — checks run in stages: discovery, then the network, then each service, then
   the conclusions drawn from them.
4. **Report** — open the Assessment Report and the Process Report. Both print cleanly to PDF.

### Assessment profiles

| Profile | What it covers |
|---|---|
| `perimeter` | What an outsider sees: subdomains, open services, banners, web surface, certificates, observable software |
| `web` | One web service in depth: response, headers, cookies, certificate, stack |
| `tls-email` | Certificate and protocol health, plus SPF, DKIM, DMARC and MTA-STS |
| `hardening` | Local configuration review and a search for credentials committed into files |
| `full` | Everything this installation can run |

---

## Tracking change over time

Save an assessment, run it again later, and AuditLight tells you exactly what moved.

![Re-running a saved assessment and reading the change report](docs/reassessment.gif)

Every finding from both runs is placed in exactly one class:

| Class | Meaning |
|---|---|
| **new** | Present now, absent from the previous run |
| **regressed** | Present in both, more severe now |
| **persisting** | Present in both, unchanged |
| **improved** | Present in both, less severe now |
| **resolved** | Present before, absent now |

Matching is by finding identity — derived from target, port, category and the specific
condition — never by text. A finding that moves to a different host is correctly treated as
a different finding.

**Authorisation expires.** A saved assessment carries the authorisation you gave it for a
fixed window, 90 days by default. When it lapses, scheduled runs stop and say so, and a
human has to re-affirm before they resume. This is deliberate: a permission that never
expires is not a permission.

**"No longer detected" is not "fixed."** A finding also leaves the results when the check
that produced it could not run, or a target was skipped. The Change Report says so, and the
Process Report tells you which it was. Read them together before telling a client something
was remediated.

**Notifications** go out per assessment, not per finding, over a webhook or plain SMTP.
Rules are `change`, `worse` (new or regressed only), or `never`. A notification that fails
is recorded rather than swallowed.

This is change tracking, not monitoring. Nothing is watched between runs; a problem that
appears and disappears in the gap is never seen. For continuous checks see the rest of the
[Hexward line](https://whop.com/nizar-tuanku/hexward-suite?utm_source=github).

---

## Seeing the surface

Every assessment produces a map of what was found where: each declared target, each host
observed beneath it, each service a check actually reached, and the findings recorded
against each.

![Rotating the surface explorer and reading the same map in the report](docs/surface.gif)

It is drawn twice, in two different shapes, because the two places it appears have
different jobs.

**In the report — a printed tree.** The Assessment Report carries the map as inline SVG:
one row per node, ordered worst-first, no overlap, no interaction required. It prints to
PDF with everything else and it reads the same in black and white.

**In the dashboard — the Surface Explorer.** On screen the map is a graph you can rotate,
zoom and click. Rotation is the point: a surface with a few dozen services is a hairball
in two dimensions, and parallax separates it in a way no static layout can. Click any node
to see what was recorded there.

The explorer is drawn with a hand-written perspective projection on a plain 2D canvas —
no WebGL, no 3D library, no third-party code of any kind. It is part of the free edition.

**What the picture does not claim.** AuditLight performs no traceroute and no adjacency
probing, so it does not know how your hosts reach one another, and it does not draw it. A
host appears under a target because its name is that target or a DNS-suffix of it. A
service appears under a host because a check observed that port. Nothing in either picture
is inferred network topology — a diagram gets believed faster than a sentence, so this one
only draws what was seen.

Saved assessments get a third picture: an **assessment timeline** in the Change Report, a
host × run grid showing how each host moved across every run. Cells for "assessed and
nothing found" and "not assessed" are deliberately different colours *and* different
shapes, because those two states look alike in a naive heatmap and mean opposite things.

---

## What it checks

All of these are built in. None of them requires anything else installed.

| Check | What it does |
|---|---|
| `subdomain` | Resolves an embedded list of common subdomain names, with wildcard detection |
| `portscan` | TCP connect scan across a curated port set |
| `banner` | Reads service banners with a hard read limit |
| `httpprobe` | HTTP status, title, headers, server software, technology fingerprint |
| `headers` | Security headers and cookie flags |
| `tlsaudit` | Protocol versions, cipher strength, certificate validity, chain, key size |
| `dnsemail` | SPF, DKIM, DMARC, MTA-STS, MX, NS |
| `secrets` | Credentials and private keys in a nominated filesystem path |
| `vulnsig` | Version-based matching against an embedded signature set |

### Optional external tools

If these are on `PATH`, matching adapters use them and the extra coverage is credited in the
report. If they are absent, the assessment still completes, and the report says which
capabilities were missing — a check that never ran must not read as a check that passed.

| Tool | Adds | Enforced safe mode |
|---|---|---|
| `nuclei` | Template-based detection | `-etags intrusive,dos,fuzz`, no out-of-band callbacks |
| `testssl.sh` | Deep TLS analysis | JSON output only |
| `lynis` | Host hardening audit | `audit system --quick`, read-only |
| `nmap` | Extended service detection | `-sV -sT --script safe`; exploit, intrusive and DoS scripts excluded |

```sh
# Debian / Ubuntu
sudo apt install -y testssl.sh lynis
# nmap is NOT distributed with AuditLight — install it yourself if you want it
sudo apt install -y nmap
```

**nmap is never bundled.** Its licence forbids redistribution inside a commercial product,
so AuditLight uses its own connect scan by default and treats nmap as strictly
bring-your-own.

---

## AI Assist (optional)

AuditLight can explain a finding in plain language with a small language model that runs on
your own hardware. It is off by default. Turn it on by starting a
[hexward-ai](https://github.com/nizartuanku/hexward-ai) sidecar and pointing AuditLight at it:

```sh
auditlight -ai-assist-url http://127.0.0.1:8435
```

Each finding on the results page then gets an **✨ Explain** button. The model writes what the
finding means and what to verify before you act. It also gets a fixed disclaimer.

On a saved assessment, findings that were present in the previous run and are absent from this
one are listed under **No longer detected since the previous run**, each with a
**✨ Why did this disappear?** button. AuditLight decides the reason itself, from its own
process record — the target was skipped, the check that found it did not complete, or the check
ran and no longer reported it — and shows that classification above the narrative. The model
only puts it into words. AuditLight never verifies a fix, so it never says "fixed".

- **The engine still decides.** The model receives one finding after AuditLight has produced
  it. It cannot add, remove, re-score or close a finding, and it cannot reclassify a change.
  If the sidecar is off, slow or broken, the button shows a short note and nothing else changes.
- **What leaves the process.** One finding: its category, checks, title, target, severity,
  status, remediation, the first paragraph of its description and a sanitised copy of its
  evidence. Matched credentials from the secrets check and full response-header dumps are
  never sent at all; evidence whose label looks like a secret (password, token, secret,
  private, credential, cookie, session, signature and similar) is dropped. Nothing goes to
  the internet. The sidecar runs where you run it.
- **Editions.** The free edition works with a sidecar on the same host. That is the `lab`
  profile, SmolLM3-3B. Pro and Team can also use one dedicated AI host for several products,
  or your own OpenAI-compatible endpoint, through `-ai-assist-key-file`. The recommended
  profile there is `smb` (Phi-4-mini-instruct). Enterprise uses Qwen3.5 (9B, or 35B-A3B as the benchmark tier) or your own endpoint.
  "Why did this disappear?" follows the change report: Pro and Team.
- **Language.** English is the supported language in this release. `-ai-assist-lang id`
  (Bahasa Indonesia) remains as an unsupported preview. More languages will be added based on
  demand.
- **Honest limit.** Small local models sometimes add general background that is not in the
  evidence. For example, they may name a well-known attack, and that background can be wrong.
  Treat the explanation as a starting point. The finding, its evidence and its fix text remain
  the record, which is why every explanation carries the "verify against raw findings" line.
- **Speed.** On a CPU-only machine an explanation takes about 15–50 seconds, depending on the
  model. Measurements are in hexward-ai's `docs/TIERS.md`.

Environment equivalents: `AUDITLIGHT_AI_ASSIST_URL`, `AUDITLIGHT_AI_ASSIST_KEY_FILE`,
`AUDITLIGHT_AI_ASSIST_LANG`, `AUDITLIGHT_AI_ASSIST_NO_THINKING=1`.

---

## Honest limits

Read these before you rely on a report.

- **Non-exploit means exploitability is not proven.** A finding marked *confirmed* was
  observed directly. One marked *likely* rests on inference, most often a version string —
  and distributions routinely back-port fixes without changing it. One marked *potential* is
  a signal worth checking, not a conclusion.
- **This is not a penetration test.** No business-logic testing, no chaining of weaknesses,
  no human creativity. It finds the recurring, mechanical problems well; it does not replace
  a tester who thinks about your application.
- **A target that does not answer is not a clean target.** When a name has no address, the
  report lists it as not assessed, with the reason. When it has one but nothing answers, the
  Process Report says so next to the 0 findings.
- **False positives happen**, especially with version-based detection. Every finding carries
  its evidence so you can check rather than trust.
- **Releases up to 0.3.6 name the wrong CVEs for most Apache and PHP versions.** Every
  Apache httpd below 2.4.52 is reported as high with CVE-2021-41773 and CVE-2021-42013, but
  those affect only 2.4.49 and 2.4.50. PHP 8.0.0 to 8.1.27 is reported as critical with
  CVE-2024-4577, but that affects only PHP on Windows in CGI mode, and the affected releases
  8.1.28, 8.2 before 8.2.20 and 8.3 before 8.3.8 are missed. ProFTPD below 1.3.5 gets
  CVE-2015-3306, which affects 1.3.5. The observed version in the finding is correct; check it
  against the vendor's advisory before you act or put it in a report.
- **Coverage is the visible surface.** Anything behind authentication is out of scope.
- **The embedded signature set is small and conservative.** It is not a vulnerability feed.
  Absence of a match is not evidence that a version is unaffected — that is what the optional
  nuclei adapter is for.
- **Change tracking compares snapshots, it does not monitor.** Nothing is watched between
  runs.
- **The surface map is a map of what was observed, not of your network.** No routes, no
  trust relationships, no adjacency — those were never measured, so they are never drawn.
- **Offline means you own freshness.** Nothing updates itself.
- **Control mapping supports an audit; it does not certify one.** It is not a legal opinion.
- **Linux only.**

## Free and paid editions

This repository is the free edition and is fully functional: the built-in checks, the
`perimeter` and `web` profiles, the authorisation gate, the Process Report, and a
watermarked preview of the Assessment Report.

The two free profiles run seven of the nine checks above. `dnsemail` and `secrets` need the
`tls-email`, `hardening` or `full` profile, which are paid.

The Surface Explorer and the attack surface map are in the free edition too. The paid
editions add every profile, the external tool adapters, the full Assessment Report with
evidence and remediation, saved and scheduled assessments with the Change Report and the
assessment timeline, notifications, machine-readable export, multi-tool correlation, report
branding, and control mapping to ISO 27001:2022, CIS v8, NIST CSF 2.0 and UU PDP.

| | Free | Pro | Team |
|---|---|---|---|
| Profiles | `perimeter`, `web` | all | all |
| Targets per job | 3 | unlimited | unlimited |
| Findings shown | 50 (overflow counted, never silent) | unlimited | unlimited |
| Assessment Report | preview | full | full |
| Saved assessments | — | 10 | unlimited |
| Scheduling + Change Report | — | yes | yes |
| Notifications | — | yes | yes |
| External tools | — | yes | yes |
| Export (JSON) | — | yes | yes |
| Control mapping | — | ISO 27001, CIS v8 | + NIST CSF 2.0, UU PDP |
| Attack surface map + explorer | yes | yes | yes |
| SIEM export (Wazuh, Splunk, syslog, webhook) | yes | yes | yes |
| Assessment timeline | — | yes | yes |
| Report branding | — | firm name and contact line | firm name replaces AuditLight's |

**Whop sells paid licences only.** Free: github.com/nizartuanku/auditlight — this repository is the free edition, Apache-2.0, no time limit; nothing on Whop is free, so try it here first.

→ **[Get AuditLight Pro or Team on Whop](https://whop.com/nizar-tuanku/auditlight?utm_source=github)**

## Configuration

```
  -listen string        address to listen on (default "127.0.0.1:8431")
  -data string          directory for job data (default "$HOME/.auditlight")
  -memory               keep jobs in memory only; nothing is written to disk
  -license string       licence key (or set AUDITLIGHT_LICENSE)
  -firm string          firm name shown on reports (paid tiers)
  -contact string       contact line in the report footer (paid tiers)
  -white-label          replace the AuditLight name on reports (Team tier)
  -console-url string   base URL used in notification links
  -no-schedule          do not run scheduled re-assessments
  -smtp-host string     SMTP host for e-mail notifications
  -smtp-port int        SMTP port (default 587)
  -smtp-user string     SMTP username
  -smtp-pass string     SMTP password (or set AUDITLIGHT_SMTP_PASS)
  -smtp-from string     From address for notifications
  -smtp-starttls        upgrade the SMTP connection with STARTTLS (default true)
  -version              print version and exit
  -ai-assist-url string       optional hexward-ai sidecar URL (off when empty)
  -ai-assist-key-file string  API key file for a dedicated AI host or your own endpoint (Pro/Team)
  -ai-assist-lang string      language of AI explanations: en (default) or id
  -ai-assist-no-thinking      disable reasoning mode (Qwen3/Qwen3.5 enterprise profiles)
  -export-file, -syslog, -hec-url, -export-webhook …  SIEM export, see below
```

## Send findings to your SIEM (Wazuh, Splunk, Elastic)

Every completed assessment can leave as
[Hexward Finding Schema](https://github.com/nizartuanku/hexward-core/blob/main/SCHEMA.md)
events (`hexward.finding/1`), the same shape every Hexward tool emits. Write a
SIEM rule once and it covers the whole line. **Available in every edition,
Free included** — one-off assessments as well as saved and scheduled ones.

What is sent follows the Change Report, so the SIEM sees movement rather than
the same findings every week:

| In the run | Sent as |
|---|---|
| First run (no previous run to compare against), or a one-off assessment | every finding `opened` |
| New since the previous run | `opened` |
| Regressed (more severe than before) | `opened`, with the new severity |
| Resolved (gone from the results) | `resolved` |
| Persisting or improved | nothing — already known to the SIEM |

```bash
# NDJSON file for a Wazuh agent, Splunk Universal Forwarder or Elastic Agent
auditlight -export-file /var/log/hexward/auditlight.ndjson

# Splunk HTTP Event Collector (token read from a file, never a flag)
auditlight -hec-url https://splunk.example:8088 -hec-token-file /etc/hexward/hec.token

# Syslog as HFS JSON or CEF, RFC 5424 by default, over udp, tcp or tls
auditlight -syslog wazuh.example:514 -syslog-network tcp
auditlight -syslog siem.example:6514 -syslog-format cef -syslog-network tls -syslog-ca-file ca.pem

# Any URL, with the same events, authenticated with a shared secret
auditlight -export-webhook https://hooks.example/hexward -export-webhook-secret-file secret.txt
```

Ready-made content: [hexward-wazuh](https://github.com/nizartuanku/hexward-wazuh)
(decoder and rules, tested on Wazuh 4.14.9) and
[TA-hexward](https://github.com/nizartuanku/TA-hexward) (Splunk add-on).

| Flag | Default | Meaning |
|---|---|---|
| `-export-file` | off | Append HFS NDJSON to this file (rotated at 50 MiB, 5 kept) |
| `-hec-url`, `-hec-token-file`, `-hec-index`, `-hec-ca-file` | off | Splunk HEC; sourcetype `hexward:finding`, source `hexward:auditlight` |
| `-syslog` | off | Collector `host:port` |
| `-syslog-format` | `json` | `json` (HFS) or `cef` |
| `-syslog-network` | `udp` | `udp`, `tcp` or `tls` (certificates are always verified) |
| `-syslog-rfc` | `5424` | `5424` or `3164` |
| `-export-webhook`, `-export-webhook-secret-file` | off | Webhook payload v2; secret sent as `X-Hexward-Token` |
| `-export-evidence` | `redacted` | `redacted` drops secret-like evidence keys; `none` sends no evidence |

The finding ID is the fingerprint, so the same condition on the same target
keeps the same identity across runs and the SIEM can close what it opened.
Evidence carries CVE, CVSS, confidence, source tools, mapped controls and the
observed values. For secret findings the matched value is never exported —
only the file and line where it was found. An export failure is logged and
never affects the assessment, its report or its notifications.

## HTTP API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/status` | Version, licence, capability matrix |
| `GET` | `/api/profiles` | Profiles and whether the licence allows them |
| `POST` | `/api/jobs` | Create a job (requires the authorisation payload) |
| `GET` | `/api/jobs/{id}` | Job detail with live progress |
| `GET` | `/api/jobs/{id}/findings` | Ranked findings |
| `GET` | `/api/jobs/{id}/surface.json` | Attack-surface graph the explorer draws |
| `GET` | `/api/jobs/{id}/report/process` | Process Report (HTML) |
| `GET` | `/api/jobs/{id}/report/assessment` | Assessment Report (HTML) |
| `GET` | `/api/jobs/{id}/report/delta` | Change Report (HTML, paid) |
| `GET` | `/api/jobs/{id}/delta` | Comparison as JSON (paid) |
| `GET` | `/api/jobs/{id}/export.json` | Machine-readable export (paid) |
| `POST` | `/api/definitions` | Save an assessment (paid) |
| `GET` | `/api/definitions` | List saved assessments |
| `POST` | `/api/definitions/{id}/run` | Run one now |
| `POST` | `/api/definitions/{id}/reauthorise` | Restart the authorisation clock |
| `DELETE` | `/api/definitions/{id}` | Remove a saved assessment |
| `GET` | `/api/ai` | Whether AI Assist is on, and why not |
| `POST` | `/api/jobs/{id}/findings/explain` | AI explanation of one finding (`{"finding_id"}`) |
| `POST` | `/api/jobs/{id}/delta/explain` | Why a finding is absent since the previous run (paid) |

Tier limits answer `402`. Authorisation failures answer `403`. Both carry a readable message.

## Responsible use

Assess only what you own or have written permission to assess. AuditLight records your
authorisation statement in a hash-chained log and prints it in the report, which protects
you — but the responsibility for having that authorisation is yours.

## Credits

AuditLight is built on the Go standard library alone. The optional adapters orchestrate
[nuclei](https://github.com/projectdiscovery/nuclei),
[testssl.sh](https://github.com/drwetter/testssl.sh),
[Lynis](https://github.com/CISOfy/lynis) and [nmap](https://nmap.org), each under its own
licence and each invoked as a separate process. Thanks to their maintainers.

## Licence

Apache License 2.0 — see [LICENSE](LICENSE).

---

Part of the **Hexward** line of self-hosted security tools ·
[Whop](https://whop.com/nizar-tuanku/hexward-suite?utm_source=github) ·
[Instagram](https://instagram.com/nizartuanku) ·
[YouTube](https://youtube.com/@nizartuanku)
