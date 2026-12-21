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
  <img alt="One finding: TLS 1.0 on ingress, with its impact, known weaknesses, fix and references" src="docs/images/report-finding-light.png" width="800">
</picture>

Each run also writes these files to `reports/<run>/`:

| File | Use it for | Sample |
|---|---|---|
| `report.md` | Tickets and wikis | [report.md](docs/sample/report.md) |
| `poam.csv` | Your plan of action and milestones (POA&M), one row per open finding | [poam.csv](docs/sample/poam.csv) |
| `findings.json`, `findings.csv` | Automation, SIEM, spreadsheets | [findings.json](docs/sample/findings.json) |
| `break-glass.txt` | Commands that restore the cluster's TLS settings as they were at audit time | [break-glass.txt](docs/sample/break-glass.txt) |
| `evidence.json` | The raw evidence behind each finding | |

## What it checks

**Post-quantum readiness:**

- TLS 1.3 only on the control plane, ingress and kubelets. ML-KEM key
  exchange exists only in TLS 1.3, so an endpoint that still accepts TLS 1.2
  lets any client connect without post-quantum protection.
- ML-KEM hybrid key exchange in effect
- Post-quantum signatures on the platform certificates (OpenShift doesn't issue
  them yet, so this stays open as a vendor dependency)

**Classical baseline** (needed today, quantum or not):

- TLS 1.2 minimum: no TLS 1.0 or 1.1
- No weak TLS 1.2 cipher suites
- Certificate key strength and expiry
- FIPS mode and etcd encryption at rest

Findings map to NIST SP 800-53, SP 800-52, SP 800-131A, NIST IR 8547,
FIPS 203/204/205 and OMB M-26-15, and optionally CNSA 2.0. The report shows
the deadlines that apply to each open finding. The full list of checks is in
[docs/CONTROLS.md](docs/CONTROLS.md).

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
| Recover from a change that went wrong | [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md) |
| Confirm a result with `openssl` on a node | [docs/VERIFY.md](docs/VERIFY.md) |
| Contribute, run the tests | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |

## Status

Tested on a live OpenShift 4.22 single-node cluster. Not yet tested live on
OpenShift 5.x or on multi-node clusters. Details: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#what-has-been-tested).

## License

Apache License 2.0.
