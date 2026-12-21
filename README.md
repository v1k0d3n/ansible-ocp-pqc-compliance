# OpenShift PQC compliance (Ansible)

Audit an OpenShift 4.x or 5.x cluster's post-quantum cryptography (PQC)
posture, report it against NIST and related frameworks, and track fixes.

- **Read-only.** The audit only reads; it changes nothing on the cluster.
- **Fails closed.** Evidence that cannot be read is reported as ERROR, never as PASS.
- **Evidence, not verdicts.** Findings map to controls; your assessor decides compliance.
- **Runs anywhere.** Same playbooks on a workstation or in Ansible Automation Platform (AAP).

Remediation is documented in every finding (commands, disruption, rollback).
Automated, gated remediation is validated in
[ocp-pqc-upgrades](https://github.com/v1k0d3n/ocp-pqc-upgrades) and will be ported here.

## What you get

Each run writes `reports/<run>/`:

| File | For |
|---|---|
| `report.html` | Security and compliance review: findings, why they matter, impact, fix, disruption, rollback, references, deadlines |
| `report.md` | The same, as Markdown (tickets, wikis) |
| `findings.json` | Automation, SIEM, comparison between runs |
| `findings.csv` | Spreadsheets |
| `poam.csv` | Plan of action and milestones: one row per open finding |
| `evidence.json` | The extracted evidence each finding is based on |
| `break-glass.txt` | Commands that restore the TLS configuration as it was at audit time |

[docs/CONTROLS.md](docs/CONTROLS.md) lists every control.
[docs/REPORTS.md](docs/REPORTS.md) explains statuses, risk acceptance and comparisons.

## Requirements

- Python 3.13 or newer (only to create `.venv`; nothing is installed outside it)
- `oc` (login, `just can-i`, break-glass)
- [`just`](https://github.com/casey/just) (optional; every recipe is a plain command)
- A login to the cluster with the read permissions in [rbac/auditor.yaml](rbac/auditor.yaml)

## Run it on a workstation

1. Clone and set up the virtualenv:

   ```sh
   git clone https://github.com/v1k0d3n/ansible-ocp-pqc-compliance.git
   cd ansible-ocp-pqc-compliance
   just setup              # or: scripts/setup.sh
   ```

2. Log in to the cluster:

   ```sh
   just login https://api.<cluster>:6443     # or: oc login --web https://api.<cluster>:6443
   ```

   Other login methods: [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md).

3. Check the workstation and your permissions:

   ```sh
   just doctor
   just access             # or: just can-i   (plain oc auth can-i)
   ```

   Fix anything marked FAIL or MISSING before continuing.

4. Run the audit:

   ```sh
   just audit
   ```

5. Read the report:

   ```sh
   just open               # newest report.html
   ```

6. After you change something, audit again and compare:

   ```sh
   just audit
   just compare            # resolved, regressed, new, still open
   ```

Run `just` with no arguments for an interactive menu.

Without `just`: `.venv/bin/ansible-playbook audit.yml` (and `access_check.yml`, `compare.yml`).

## Options

Edit [config/settings.yml](config/settings.yml) or pass `-e`:

| Variable | Default | Effect |
|---|---|---|
| `pqc_frameworks` | NIST set | Frameworks referenced. Add `cnsa_2_0` for National Security Systems (`just audit-cnsa`) |
| `pqc_require_fips` | `false` | Score FIPS mode as required (`just audit-fips`) |
| `pqc_read_machineconfigs` | `true` | Read rendered MachineConfigs for kubelet and FIPS evidence |
| `pqc_fail_on_open` | `false` | Fail the run when scored findings are open (scheduled jobs, pipelines) |
| `pqc_exceptions_file` | `config/exceptions.yml` | Risk acceptances ([example](config/exceptions.example.yml)) |

## Run it in AAP

See [docs/AAP.md](docs/AAP.md): execution environment, project, credential and job templates.

## Safety

- Every cluster call is a read (`k8s_info`) or an access review (the API behind `oc auth can-i`).
- Rendered MachineConfigs contain the cluster pull secret. The audit reads them
  only to extract kubelet TLS settings and FIPS mode, with `no_log`, and never
  writes them anywhere. Set `pqc_read_machineconfigs: false` to skip them.
- Reports contain cluster details. They are written with mode 0600 and are git-ignored.
- Before changing anything a report recommends, take an etcd backup and keep
  `break-glass.txt` from the latest run outside the cluster. See [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md).

## What was verified

| Check | Result |
|---|---|
| Unit tests (assessment engine) | 42 pass (`just test`); offline end-to-end render test (`tests/integration/run.sh`) |
| Live audit, OpenShift 4.22 single-node, after TLS 1.3 hardening | All 24 evidence sources read. TLS, ML-KEM and cipher controls PASS on all 10 surfaces, matching live handshakes (TLS 1.2 rejected, X25519MLKEM768 negotiated). Open: etcd encryption at rest; classical CA signatures (vendor dependency). Two runs compared: no drift. No secret material in reports |
| OpenShift 5.x | Platform data from openshift/api release-5.0; live run pending |
| Multi-node | Pending |

## Development

```sh
just setup-dev          # adds lint and test tools to .venv
just check              # everything CI runs
git config core.hooksPath .githooks   # blocks commits with secrets or lab details
```

## License

Apache License 2.0.
