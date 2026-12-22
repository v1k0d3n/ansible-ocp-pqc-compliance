# Usage

Every command runs from the repository root.

## Setup

```sh
just setup               # or: scripts/setup.sh
just doctor              # checks .venv, tools, login and that the cluster answers
```

`setup` creates `.venv` with Python 3.13 or newer and installs the pinned
packages and the `kubernetes.core` collection into it. Nothing is installed
outside the repository. If your default `python3` is older, point it at a newer
one: `PYTHON=python3.13 just setup`. To rebuild from scratch:
`scripts/setup.sh --recreate`.

## Audit options

| Command | What it does |
|---|---|
| `just audit` | Standard audit against the NIST frameworks |
| `just audit-cnsa` | Also scores CNSA 2.0 (National Security Systems). OpenShift 4.x cannot meet it: it has no ML-KEM-1024 |
| `just audit-fips` | Scores FIPS mode as required |
| `just audit-measure` | Also measures what endpoints accept (connects to nodes and routers; read-only). See [MEASURE.md](MEASURE.md) |
| `just audit -e <var>=<value>` | Any setting below, for one run |

Permanent settings go in [config/settings.yml](../config/settings.yml):

| Setting | Default | Effect |
|---|---|---|
| `pqc_frameworks` | NIST set | Frameworks to report against. Add `cnsa_2_0` for National Security Systems |
| `pqc_require_fips` | `false` | Score FIPS mode as required |
| `pqc_read_machineconfigs` | `true` | Read rendered MachineConfigs for kubelet TLS and FIPS evidence. See [Pull secret](#pull-secret) |
| `pqc_measure` | `false` | Measure what endpoints accept. See [MEASURE.md](MEASURE.md) |
| `pqc_fail_on_open` | `false` | Make the run fail when findings are open, for pipelines and scheduled jobs |
| `pqc_report_dir` | `reports` | Where runs are written |
| `pqc_report_formats` | all | Which files to write |
| `pqc_exceptions_file` | `config/exceptions.yml` | Risk acceptances. See [REPORTS.md](REPORTS.md#risk-acceptance) |

## Reports

```sh
just open                # newest report.html in your browser
just show                # newest report.md in the terminal
just reports             # every run
just compare             # the two newest runs: resolved, regressed, new, still open
just compare -e pqc_compare_before=<run> -e pqc_compare_after=<run>
```

Reports contain cluster details (hostnames, node and pool names). They are
written readable by you only, and `reports/` is git-ignored. Don't attach them
to public issues.

## Without just

`just` only wraps these commands:

```sh
scripts/setup.sh
export ANSIBLE_CONFIG=$PWD/ansible.cfg
.venv/bin/ansible-playbook access_check.yml
.venv/bin/ansible-playbook audit.yml
.venv/bin/ansible-playbook compare.yml
scripts/can-i.sh             # permission check with plain oc auth can-i
```

## What the audit reads

Every cluster call is a read (`get`, `list`) or an access review, the API behind
`oc auth can-i`. `just access` lists each permission the audit uses and why;
[rbac/auditor.yaml](../rbac/auditor.yaml) grants exactly those.

### Pull secret

Kubelet TLS settings and FIPS mode are only visible in the rendered
MachineConfigs, and those also contain the cluster pull secret. The audit reads
them with logging turned off, keeps only the kubelet TLS settings and the FIPS
flag, and never writes the rest anywhere. A test checks that no pull-secret
content reaches a report.

If your policy forbids reading them, set `pqc_read_machineconfigs: false`. The
kubelet and FIPS checks then report ERROR (no evidence) instead of a result.
