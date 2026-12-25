# Usage

Every command runs from the repository root.

## Setup

```sh
just setup               # or: scripts/setup.sh
just doctor              # checks .venv, tools, login and that the cluster answers
```

`setup` creates `.venv` with Python 3.13 or newer and installs the pinned
packages into it, and the `kubernetes.core` collection into
`.ansible/collections`. Nothing is installed outside the repository. If your default `python3` is older (RHEL 9 ships 3.9),
install a newer one and point setup at it: `sudo dnf install python3.14`, then
`PYTHON=python3.14 just setup`. To rebuild from scratch:
`scripts/setup.sh --recreate`.

If setup stops before printing `Ready.`:

1. Run `scripts/doctor.sh --offline` to see what is missing.
2. If installing collections failed, check access to Galaxy (or your mirror,
   proxy and CA settings), then run the step on its own for detail:
   `.venv/bin/ansible-galaxy collection install -r collections/requirements.yml -p .ansible/collections -vvv`

## Audit options

| Command | What it does |
|---|---|
| `just audit` | Standard audit against the default frameworks: NIST, OMB M-26-15 and RFC 8996 |
| `just audit-cnsa` | Also scores CNSA 2.0 (National Security Systems). OpenShift offers no pure ML-KEM-1024 group, only the SecP384r1MLKEM1024 hybrid. Whether the hybrid is acceptable is for your authorizing official: that configuration is reported MANUAL |
| `just audit-fips` | Scores FIPS mode as required |
| `just audit-measure` | Also measures what endpoints accept (connects to nodes and routers; read-only). See [MEASURE.md](MEASURE.md) |
| `just audit -e <var>=<value>` | Any setting below, for one run |

Permanent settings go in [config/settings.yml](../config/settings.yml):

| Setting | Default | Effect |
|---|---|---|
| `pqc_frameworks` | NIST, OMB M-26-15, RFC 8996 | Frameworks to report against. Add `cnsa_2_0` for National Security Systems |
| `pqc_profiles` | NIST, U.S. federal, BSI, EU high-risk | Dated framework profiles judged against the CBOM. See [PROFILES.md](PROFILES.md) |
| `pqc_assess_at` | evidence time | Judge as of another date, for example `2031-01-01T00:00:00Z`: the framework profiles, certificate expiry and the expiry of risk acceptances |
| `pqc_require_fips` | `false` | Score FIPS mode as required |
| `pqc_read_machineconfigs` | `true` | Read rendered MachineConfigs for kubelet TLS, FIPS and SSH evidence. See [Pull secret](#pull-secret) |
| `pqc_measure` | `false` | Measure what endpoints accept. More options in [MEASURE.md](MEASURE.md#options) |
| `pqc_fail_on_open` | `false` | Make the run fail when findings are open, for pipelines and scheduled jobs |
| `pqc_report_dir` | `reports` | Where runs are written |
| `pqc_report_formats` | all | Which files to write: `json`, `md`, `html`, `csv`, `poam`, `break-glass`, `cbom` |
| `pqc_publish_s3` | `false` | Copy each run to an S3 bucket as one ZIP. See [REPORTS.md](REPORTS.md#copy-a-run-to-s3) |
| `pqc_exceptions_file` | `config/exceptions.yml` | Risk acceptances. See [REPORTS.md](REPORTS.md#risk-acceptance) |

## Reports

```sh
just open                # newest report.html in your browser
just show                # newest report.md in the terminal
just reports             # every run
just compare             # the two newest runs: resolved, regressed, new, still open
just compare -e pqc_compare_before=<run> -e pqc_compare_after=<run>
just validate-cbom      # newest cbom.json against the CycloneDX 1.7 schema (needs: just setup-dev)
just verify-report      # newest run's files against SHA256SUMS.txt
```

`just compare` refuses two runs from different clusters. To compare them
anyway: `-e pqc_compare_allow_other_cluster=true`.

Reports contain cluster details (hostnames, node and pool names). They are
written readable by you only, and `reports/` is git-ignored. Don't attach them
to public issues.

## Without just

`just` only wraps these commands:

```sh
scripts/setup.sh
export ANSIBLE_CONFIG=$PWD/ansible.cfg
.venv/bin/ansible-playbook access_check.yml
.venv/bin/ansible-playbook audit.yml                       # -e pqc_measure=true to measure
.venv/bin/ansible-playbook compare.yml
.venv/bin/ansible-playbook score_cbom.yml -e pqc_cbom_file=/path/to/cbom.json
.venv/bin/ansible-playbook tools.yml                       # pinned OPA into .venv/bin
scripts/can-i.sh             # permission check with plain oc auth can-i
scripts/doctor.sh            # workstation, login and cluster check
```

## What the audit reads

Every cluster call is a read (`get`, `list`) or an access review, the API behind
`oc auth can-i`. `just access` checks each permission the audit needs and
prints any that is missing, with the reason.
[rbac/auditor.yaml](../rbac/auditor.yaml) grants them.

The opt-in measurement (`just audit-measure`) also opens network connections
to node and router ports. It sends no credentials and completes no handshake:
[MEASURE.md](MEASURE.md).

### Pull secret

Kubelet TLS settings, FIPS mode and the SSH configuration are only visible in
the rendered MachineConfigs, and those also contain the cluster pull secret.
The audit reads them with logging turned off and keeps only:

- the kubelet TLS settings,
- the FIPS flag,
- the SSH authorized public keys (comments dropped), crypto policy and sshd
  overrides.

It never writes the rest anywhere. A test checks that no pull-secret content
reaches a report.

If your policy forbids reading them, set `pqc_read_machineconfigs: false`. The
kubelet, FIPS and SSH checks (PQC-SSH-01/02/03) and PQC-OPS-03 then report
ERROR (no evidence) instead of a result. `just access` still checks that
permission and reports it as missing.
