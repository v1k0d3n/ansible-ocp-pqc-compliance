# OpenShift PQC Compliance

Check whether your OpenShift cluster is ready for post-quantum cryptography,
and get a report your security team can act on.

The audit only reads from the cluster. It never changes anything. It works on
OpenShift 4.x and 5.x, from your workstation or from Ansible Automation Platform.

## Run your first audit

You need Python 3.13 or newer, [`oc`](https://mirror.openshift.com/pub/openshift-v4/clients/ocp/stable/)
and [`just`](https://github.com/casey/just) (`brew install just`).

```sh
git clone https://github.com/v1k0d3n/ansible-ocp-pqc-compliance.git
cd ansible-ocp-pqc-compliance

just setup                                 # installs everything into .venv
just login https://api.<cluster>:6443      # opens your browser to log in
just access                                # confirms you can read what the audit needs
just audit                                 # about a minute
just open                                  # opens the report
```

After you fix something, run `just audit` again, then `just compare` to see what
changed. Run `just` on its own for a menu of everything.

If `just access` reports missing permissions, see
[docs/AUTHENTICATION.md](docs/AUTHENTICATION.md).

## What you get

An HTML report like this one, built from sample data. To see all of it, read
the [Markdown version](docs/sample/report.md) here, or download
[report.html](docs/sample/report.html) and open it in a browser.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-summary-dark.png">
  <img alt="Report summary: pass and fail counts, each control's status, and the deadlines that apply" src="docs/images/report-summary-light.png" width="800">
</picture>

Every finding says what was checked, why it matters, what is at risk while it
stays open, and how to fix it and roll the fix back:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-finding-dark.png">
  <img alt="One finding: TLS 1.1 on ingress, with its impact, known weaknesses, fix and references" src="docs/images/report-finding-light.png" width="800">
</picture>

Each run also writes these files to `reports/<run>/`:

| File | Use it for | Sample |
|---|---|---|
| `report.md` | Tickets and wikis | [report.md](docs/sample/report.md) |
| `poam.csv` | Your plan of action and milestones (POA&M), one row per open finding | [poam.csv](docs/sample/poam.csv) |
| `findings.json`, `findings.csv` | Automation, SIEM, spreadsheets | [findings.json](docs/sample/findings.json) |
| `break-glass.txt` | Commands that restore the cluster's TLS settings as they were at audit time | [break-glass.txt](docs/sample/break-glass.txt) |
| `evidence.json` | The raw evidence behind each finding | |
| `cbom.json` | Cryptography bill of materials (CBOM, CycloneDX 1.7): every algorithm, protocol, certificate and key found, with where it is used. `just validate-cbom` ([how](docs/REPORTS.md#cbom)) | [cbom.json](docs/sample/cbom.json) |
| `SHA256SUMS.txt` | Proving the files weren't changed later: `just verify-report` ([how](docs/REPORTS.md#checksums-integrity)) | |

## What it checks, and what it doesn't

The audit covers the platform's own TLS endpoints, its CA certificates and a
few cluster settings. It does not cover the whole cluster.

| Area | Checked | What is checked |
|---|---|---|
| Control plane TLS (API servers, OAuth, etcd, controller manager, scheduler) | Yes | TLS 1.3 only, cipher suites, ML-KEM key exchange |
| Ingress router TLS | Yes | Same, for every IngressController |
| Kubelet TLS | Yes | Same, for every MachineConfigPool |
| Platform CA certificates (7 bundles), proxy trusted CA, registry CAs | Yes | Signature algorithm (post-quantum or not), key strength, expiry |
| TLS profile settings | Yes | Profile set explicitly; all components follow it (where the Tech Preview gate is on) |
| FIPS mode | Yes | Same on every MachineConfigPool; enabled, when you require it |
| etcd encryption at rest | Yes | Enabled (aescbc or aesgcm) and finished on every API server |
| Serving (leaf) certificates | No | Not read. Operator-issued ones are signed by the CAs above; custom API or ingress certificates may not be |
| Other platform endpoints (operators, monitoring, registry, webhooks) | No | |
| Passthrough routes and your own workloads | No | |
| SSH user keys (MachineConfigs) | Yes | Key type and size; post-quantum or not. Comments are dropped |
| SSH key exchange and host keys | Measured only | Needs the opt-in measurement (`just audit-measure`); MANUAL without it |
| Node crypto policy (RHCOS) | Partly | Shown when a MachineConfig sets it |
| Service account token signing key | No | |
| Image signature trust roots | Yes | Key types in ClusterImagePolicy and ImagePolicy (post-quantum or not) |
| Pod network encryption (OVN IPsec) | Yes | Mode (Full, External, Disabled). The IKE key exchange is not readable: MANUAL when on |
| etcd backups | No | |
| External services (identity providers, KMS, registries) | No | |

By default, ML-KEM is judged from configuration, not by connecting. An
endpoint passes only if it is TLS 1.3 only and runs on an OpenShift release
where a handshake test confirmed ML-KEM (so far only 4.22). Otherwise it
needs a manual check, as it also does when FIPS mode is on or unknown
(FIPS mode can remove ML-KEM).

`just audit-measure` replaces this with what each endpoint actually accepts
([docs/MEASURE.md](docs/MEASURE.md)). Either way, the result describes what
the endpoint accepts: a client that doesn't offer ML-KEM still connects
with classical key exchange.

Anything the audit can't read or prove is reported as ERROR or MANUAL, never
as PASS.

The checks fall into two groups:

- **Post-quantum readiness:** TLS 1.3 only, ML-KEM key exchange and
  post-quantum certificate signatures. ML-KEM exists only in TLS 1.3, so an
  endpoint that still accepts TLS 1.2 lets any client connect without
  post-quantum protection. OpenShift doesn't issue post-quantum certificates
  yet, so that finding stays open as a vendor dependency.
- **Classical baseline**, needed today whether or not quantum computers
  arrive: TLS 1.2 minimum, no weak cipher suites, certificate strength and
  expiry, FIPS mode, and etcd encryption.

Findings map to NIST SP 800-53, SP 800-52, SP 800-131A, NIST IR 8547,
FIPS 203/204/205 and OMB M-26-15, and optionally CNSA 2.0. The report shows
the deadlines that apply to each open finding. Every check is described in
[docs/CONTROLS.md](docs/CONTROLS.md).

The report also judges the CBOM against dated framework profiles: NIST IR
8547, U.S. federal (OMB M-26-15), BSI TR-02102 and the EU PQC roadmap, plus
PCI DSS 12.3.3 if you turn it on. Each shows what is allowed today and what
changes on which date. See [docs/PROFILES.md](docs/PROFILES.md).

## Before you fix anything

Take an etcd backup and keep `break-glass.txt` from your latest run somewhere
off the cluster. Some fixes reboot nodes. Each finding lists its disruption
and rollback; [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md) covers recovery.

This project tells you what to fix. To apply the TLS changes with safety checks
and rollback, use [ocp-pqc-upgrades](https://github.com/v1k0d3n/ocp-pqc-upgrades).

## Docs

| To | Read |
|---|---|
| Change settings, run without `just`, add CNSA 2.0 or FIPS | [docs/USAGE.md](docs/USAGE.md) |
| Log in with a token or a read-only service account | [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) |
| Run it in Ansible Automation Platform | [docs/AAP.md](docs/AAP.md) |
| Understand statuses, accept a risk, compare runs | [docs/REPORTS.md](docs/REPORTS.md) |
| See every control and its references | [docs/CONTROLS.md](docs/CONTROLS.md) |
| Choose framework profiles, score a vendor's CBOM | [docs/PROFILES.md](docs/PROFILES.md) |
| Gate a pipeline on a CBOM with OPA (Rego) | [docs/POLICY.md](docs/POLICY.md) |
| Measure what endpoints actually accept (opt-in) | [docs/MEASURE.md](docs/MEASURE.md) |
| Recover from a change that went wrong | [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md) |
| Confirm a result with `openssl` on a node | [docs/VERIFY.md](docs/VERIFY.md) |
| Contribute, run the tests | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |

## Status

Tested on a live OpenShift 4.22 single-node cluster. Not yet tested live on
OpenShift 5.x or on multi-node clusters. Details: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#what-has-been-tested).

## License

Apache License 2.0.
