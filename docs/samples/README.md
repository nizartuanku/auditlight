# Sample run

This is real AuditLight output, not a mockup. The published free edition
(0.3.7, `auditlight-free-0.3.7-linux-amd64.tar.gz` from the release page) ran a
`perimeter` assessment against two servers that are outdated on purpose. The
job was authorised and confirmed through the same `/api/jobs` flow the console
uses. [`sample-job.json`](sample-job.json),
[`sample-findings.json`](sample-findings.json) and
[`sample-surface.json`](sample-surface.json) are the API responses; they were
only re-indented for reading.

AI Assist was off, so this sample shows the detection engine on its own, not a
model's narration.

## The targets

Both are public Docker images on a private Docker network. The nginx one gets a
weak TLS configuration, [`lab/nginx-old-tls.conf`](lab/nginx-old-tls.conf):

| Target | What it runs |
|---|---|
| `172.31.250.10` | `httpd:2.4.50`, Apache httpd from October 2021 |
| `172.31.250.20` | `nginx:1.10.3` from 2017, with TLS 1.0 and 1.1 enabled and a self-signed certificate valid for 20 days |

No customer host or network is reproduced here. The operator statement, the
re-typed target list and the `entry_hash` from the authorisation log are in the
`authz` block of `sample-job.json`, as for every AuditLight job.

## Run it yourself

[`lab/lab.sh`](lab/lab.sh) starts the same two servers. It needs Linux, Docker
and `openssl`. No port is published, but the servers are vulnerable, so remove
them when you are done.

```bash
docs/samples/lab/lab.sh up
./auditlight                  # open http://127.0.0.1:8431
# new assessment, profile "perimeter", targets 172.31.250.10 and 172.31.250.20
docs/samples/lab/lab.sh down
```

## What AuditLight found

37 findings: 1 high, 12 medium, 13 low, 11 info. The ones worth reading first:

| Target | Port | Severity | Title | CVE |
|---|---|---|---|---|
| `172.31.250.10` | 80 | **high** | Apache httpd 2.4.50 is affected by known issues | CVE-2021-42013 |
| `172.31.250.10` | 80 | medium | Apache httpd 2.4.50 is affected by known issues | CVE-2021-44790 |
| `172.31.250.20` | 80, 443 | medium | nginx 1.10.3 is affected by known issues | CVE-2021-23017 |
| `172.31.250.20` | 443 | medium | TLS 1.0 is still accepted | |
| `172.31.250.20` | 443 | medium | TLS 1.1 is still accepted | |
| `172.31.250.20` | 443 | medium | 10 cipher suite(s) considered insecure are accepted | |
| `172.31.250.20` | 443 | medium | Certificate is self-signed | |
| `172.31.250.20` | 443 | medium | Certificate expires in 19 day(s) | |
| `172.31.250.20` | 443 | medium | HSTS is not set | |
| both | 80, 443 | medium | Content Security Policy is not set | |

The `low` and `info` findings are missing security headers, version numbers
shown in the `Server` header, TLS 1.3 not offered, and a record of each service
that was reached.

**Read the CVE lines as "check this", not as proof.** AuditLight compared the
version each server announced with a built-in list; it did not try an exploit.
Two Apache lines appear because two CVEs with different conditions match:
CVE-2021-44790 needs mod_lua, and the description says so. The version ranges
for all three CVEs match the NVD entries as of 2 January 2027.

## The surface map

`sample-surface.json` is the graph that the Surface Explorer draws and the
Assessment Report prints as a tree: the two targets, the services reached on
each (`svc:172.31.250.10:80`, `svc:172.31.250.20:443`, …) and the finding IDs
attached to them. It holds only what a check reached.

## What this sample does not show

- **Subdomain discovery.** The targets are IP addresses, and `sample-job.json`
  says so next to the `subdomain` check.
- **Checks outside the `perimeter` profile.** `secrets`, `nuclei`, `testssl.sh`,
  `lynis` and `nmap` did not run.
- **JSON export of the whole job.** In the free edition
  `GET /api/jobs/{id}/export.json` answers HTTP 402: *"Machine-readable export is
  available on the Pro and Team tiers."*
- **Change over time.** The Change Report needs a second run of a saved
  assessment. See "Tracking change over time" in the main README.

Releases up to 0.3.6 named wrong CVEs for some Apache, PHP and OpenSSH
versions; the changelog for 0.3.6 and 0.3.7 lists them. The sample published
here before 2 January 2027 contained two of those lines.
