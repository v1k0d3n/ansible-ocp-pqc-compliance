# OpenShift PQC Compliance

Check whether your OpenShift cluster is ready for post-quantum cryptography,
and get a report your security team can act on.

The audit only reads from the cluster. It never changes anything. It works on
OpenShift 4.x and 5.x, from your workstation or from Ansible Automation Platform.

## Run your first audit

### Prepare your workstation

Install Git, Bash, Python 3.13 or newer with `venv`, [just](https://github.com/casey/just)
and the [OpenShift CLI](https://mirror.openshift.com/pub/openshift-v4/clients/ocp/stable/)
(`oc`). Choose an `oc` version compatible with your cluster and put it on your
`PATH`. On macOS with Homebrew, you can install Python and just with
`brew install python@3.14 just`.

Setup needs access to PyPI and Ansible Galaxy or configured mirrors. It
installs Python packages (including Ansible) in `.venv/` and collections in
`.ansible/collections/`. The recipes use these automatically.

```sh
git clone https://github.com/v1k0d3n/ansible-ocp-pqc-compliance.git
cd ansible-ocp-pqc-compliance
just setup
scripts/doctor.sh --offline
```

Look for `Ready.` at the end of setup and `doctor: ready` after the offline
check. Neither step needs cluster credentials. Contributors can use
`just setup-dev` for the additional [development tools](docs/DEVELOPMENT.md).

### Connect and audit

Replace the example URL with your cluster's API endpoint.

```sh
just login https://api.example.com:6443    # opens your browser to log in
just whoami                              # confirm the identity and cluster
just doctor                              # check the workstation and cluster
just access                              # check read permissions
just audit                               # write reports to reports/<run>/
just open                                # open the latest HTML report
```

Run `just` on its own for a menu. Review [authentication and permissions](docs/AUTHENTICATION.md)
before granting access. Rendered MachineConfigs can contain the cluster pull
secret. See [measurement requirements](docs/MEASURE.md) before running the
optional active endpoint checks with `just audit-measure`.

### Troubleshoot setup

- **Python selection.** To choose the interpreter for a new environment, run
  `PYTHON="$(command -v python3.13)" just setup` with Python 3.13 installed.
  Setup reuses an existing environment. To change its interpreter, use
  `PYTHON="$(command -v python3.13)" scripts/setup.sh --recreate`. This
  deletes and rebuilds `.venv/` and leaves the reports in place.
- **Setup exits before printing `Ready.`** Run `scripts/doctor.sh --offline`
  to see which dependencies are present. To find the failing command, rerun
  with `bash -x scripts/setup.sh`. Review trace output for sensitive values
  before sharing it.
- **Collection installation fails.** Check access to Galaxy or your internal
  mirror, including proxy and trusted CA settings. For details, run the
  collection installer directly from the repository root.

```sh
.venv/bin/ansible-galaxy collection install --upgrade \
  -r collections/requirements.yml -p .ansible/collections -vvv
```

## What you can do

| Command | What it does |
|---|---|
| `just audit` | Read-only audit. Writes a report to `reports/<run>/` |
| `just audit-measure` | Same, and also connects to each endpoint to see what it really accepts. Read-only, opt-in: [docs/MEASURE.md](docs/MEASURE.md) |
| `just audit-fips` | Scores FIPS mode as required |
| `just audit-cnsa` | Also scores CNSA 2.0 (National Security Systems) |
| `just compare` | Shows what changed between the two newest runs: fixed, regressed, new |
| `just score-cbom <file>` | Judges any CycloneDX CBOM, yours or a vendor's, against the dated framework profiles. No cluster needed |
| `just validate-cbom` | Checks the newest `cbom.json` against the CycloneDX 1.7 schema |
| `just verify-report` | Checks the newest run's files against their SHA-256 manifest |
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
| `evidence.json` | The raw evidence behind each finding | |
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

## Before you fix anything

1. Take an etcd backup.
2. Keep `break-glass.txt` from your latest run somewhere off the cluster.
3. Read the finding's disruption and rollback. Some fixes reboot nodes.

Recovery: [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md). This project only tells
you what to fix. To apply the TLS changes with prechecks and rollback, use
[ocp-pqc-upgrades](https://github.com/v1k0d3n/ocp-pqc-upgrades).

## Docs

| To | Read |
|---|---|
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
| Recover from a change that went wrong | [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md) |
| Contribute, run the tests | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |

## Status

Version 0.2.0. Tested live on an OpenShift 4.22 single-node cluster, with and
without the measurement. Not yet tested live on OpenShift 5.x, multi-node
clusters, FIPS clusters or in AAP. Details:
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#what-has-been-tested).

## License

Apache License 2.0.
