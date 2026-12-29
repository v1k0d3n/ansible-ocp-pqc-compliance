# OpenShift PQC Compliance

Check whether your OpenShift cluster is ready for post-quantum cryptography,
and get a report your security team can act on.

The audit only reads from the cluster. It never changes anything. It runs
from your workstation or as a job in Ansible Automation Platform. Tested
live on OpenShift 4.22 both ways (AAP 2.7), and on OpenShift 5.0 from a
workstation.

Who it is for and what to expect: [docs/GUIDE.md](docs/GUIDE.md).

## Run your first audit

You need Python 3.13 or newer, [`oc`](https://mirror.openshift.com/pub/openshift-v4/clients/ocp/stable/)
and [`just`](https://github.com/casey/just):

- RHEL 9: `sudo dnf install python3.14 git`, and `just` from its
  [releases page](https://github.com/casey/just/releases).
- macOS: `brew install python@3.14 just`.

```sh
git clone https://github.com/v1k0d3n/ansible-ocp-pqc-compliance.git
cd ansible-ocp-pqc-compliance

just setup                                 # installs everything inside this folder
just login https://api.<cluster>:6443      # opens your browser to log in
just access                                # confirms you can read what the audit needs
just audit                                 # about a minute
just open                                  # opens the report
```

Run `just` on its own for a menu, or `just workflow` for the typical order
of work. If `just access` reports missing
permissions, see [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md).

## What you can do

| Command | What it does |
|---|---|
| `just audit` | Read-only audit. Writes a report to `reports/<run>/` |
| `just audit-measure` | Same, and also connects to each endpoint to see what it really accepts. Read-only, opt-in: [docs/MEASURE.md](docs/MEASURE.md) |
| `just audit-fips` | Scores FIPS mode as required |
| `just audit-cnsa` | Also scores CNSA 2.0 (National Security Systems) |
| `just compare` | Shows what changed between the two newest runs: fixed, regressed, new |
| `just score-cbom <file>` | Judges a CycloneDX 1.6 or 1.7 CBOM, yours or a vendor's, against the dated framework profiles. No cluster needed |
| `just validate-cbom` | Checks the newest `cbom.json` against the CycloneDX 1.7 schema. Needs `just setup-dev` once |
| `just verify-report` | Checks the newest run's files against their SHA-256 manifest |
| `just fetch-report` | Downloads a report an AAP job uploaded to S3, and checks it: [docs/AAP.md](docs/AAP.md#8-get-a-report) |
| `just doctor` | Checks your workstation, login and cluster |

Settings (frameworks, profiles, formats, FIPS) are in
[config/settings.yml](config/settings.yml). Any of them can be set for one
run: `just audit -e pqc_require_fips=true`. All options:
[docs/USAGE.md](docs/USAGE.md).

To fail a pipeline on a CBOM with Open Policy Agent instead, see
[docs/POLICY.md](docs/POLICY.md).

## What you get

An HTML report like this one, built from sample data. To see all of it, read
the [Markdown version](docs/sample/report.md), or download
[report.html](docs/sample/report.html) and open it in a browser.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-summary-dark.png">
  <img alt="Report summary: pass and fail counts, each control's status, and the deadlines that apply" src="docs/images/report-summary-light.png" width="800">
</picture>

Every finding says what was checked, why it matters, what is at risk while it
stays open, and how to fix it and roll the fix back.

Each run writes these files to `reports/<run>/`:

| File | Use it for | Sample |
|---|---|---|
| `report.html`, `report.md` | Reading, tickets and wikis | [report.md](docs/sample/report.md) |
| `poam.csv` | Your plan of action and milestones (POA&M), one row per open finding | [poam.csv](docs/sample/poam.csv) |
| `findings.json`, `findings.csv` | Automation, SIEM, spreadsheets | [findings.json](docs/sample/findings.json) |
| `cbom.json` | Cryptography bill of materials (CycloneDX 1.7): every algorithm, protocol, certificate and key found | [cbom.json](docs/sample/cbom.json) |
| `break-glass.txt` | Commands that restore the cluster's TLS settings as they were at audit time | [break-glass.txt](docs/sample/break-glass.txt) |
| `evidence.json` | The extracted evidence behind each finding. Raw cluster objects are never stored | |
| `SHA256SUMS.txt` | Proving the files weren't changed later | |

How to read them: [docs/REPORTS.md](docs/REPORTS.md).

## What it checks

- **Post-quantum readiness:** TLS 1.3 only, ML-KEM key exchange, post-quantum
  certificate and image signatures, SSH key exchange.
- **Classical baseline:** TLS 1.2 minimum, no weak cipher suites, certificate
  strength and expiry, SSH keys, FIPS mode, etcd encryption, pod network
  encryption (IPsec).
- **Dated framework profiles:** what NIST IR 8547, U.S. federal (OMB M-26-15),
  BSI TR-02102 and the EU PQC roadmap allow today and from which date, plus
  PCI DSS 12.3.3 if you turn it on: [docs/PROFILES.md](docs/PROFILES.md).

It covers the platform's own TLS endpoints, CA certificates, nodes and a few
cluster settings, not your workloads. Anything it can't read or prove is
reported as ERROR or MANUAL, never as PASS. What is and isn't covered:
[docs/COVERAGE.md](docs/COVERAGE.md). Every check:
[docs/CONTROLS.md](docs/CONTROLS.md).

## Fix what the report lists

This project only tells you what to fix. The changes are made with
[ansible-ocp-pqc-remediate](https://github.com/v1k0d3n/ansible-ocp-pqc-remediate):
etcd backup, preflight, apply, verify and rollback. Each TLS finding in the
report names its command there.

1. Keep `break-glass.txt` from your latest run somewhere off the cluster.
2. Read the finding's disruption and rollback. Some fixes reboot nodes.
3. In ansible-ocp-pqc-remediate, in this order:

   ```sh
   just etcd-backup              # back up first
   just tls-preflight            # which steps can run, and why not
   just ssh-verify               # the way back in if the API stops answering
   just tls-ingress-apply        # then tls-kubelet-worker-apply,
                                 # tls-kubelet-master-apply, tls-api-apply
   ```

4. Back here: `just audit`, then `just compare`.

`just workflow` prints this order. Recovery when a change goes wrong:
[docs/BREAK-GLASS.md](docs/BREAK-GLASS.md).

## Docs

| To | Read |
|---|---|
| Know who this is for, what to expect, and who does what | [docs/GUIDE.md](docs/GUIDE.md) |
| Change settings, run without `just` | [docs/USAGE.md](docs/USAGE.md) |
| Log in with a token or a read-only service account | [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) |
| Run it in Ansible Automation Platform | [docs/AAP.md](docs/AAP.md) |
| See what is and isn't checked | [docs/COVERAGE.md](docs/COVERAGE.md) |
| Understand statuses, accept a risk, compare runs | [docs/REPORTS.md](docs/REPORTS.md) |
| See every control and its references | [docs/CONTROLS.md](docs/CONTROLS.md) |
| Choose framework profiles, score a vendor's CBOM | [docs/PROFILES.md](docs/PROFILES.md) |
| Gate a pipeline on a CBOM with OPA (Rego) | [docs/POLICY.md](docs/POLICY.md) |
| Measure what endpoints actually accept (opt-in) | [docs/MEASURE.md](docs/MEASURE.md) |
| Confirm a result with `openssl` on a node | [docs/VERIFY.md](docs/VERIFY.md) |
| Use `break-glass.txt`, and find the recovery guide | [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md) |
| Contribute, run the tests | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |

## Status

Version 0.4.0. Tested live on OpenShift 4.22 single-node and multi-node
clusters, with and without the measurement, from a workstation and from
AAP 2.7. Tested live on OpenShift 5.0 (multi-node, RHEL CoreOS 9 nodes),
with and without the measurement, from a workstation. Not yet tested on
FIPS clusters or on RHEL CoreOS 10 nodes. Hosted control planes are not
supported. Details:
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#what-has-been-tested).

## License

Apache License 2.0: see [LICENSE](LICENSE).

Three files are GPL-3.0-or-later: see [COPYING](COPYING). They make the
opt-in measurement: `plugins/modules/pqc_measure.py`,
`plugins/module_utils/pqc_probe.py` and `plugins/plugin_utils/measure.py`.
Every file names its licence in its header.
