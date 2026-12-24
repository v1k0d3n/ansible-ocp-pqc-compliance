# Ansible Automation Platform

> **Not yet run in AAP.** CI runs the unit tests, the syntax check and
> `ansible-test sanity` on ansible-core 2.16 (the AAP 2.5 version), on
> Python 3.12, not inside an execution environment. The execution
> environment below has not been built in CI. The playbooks were run live
> from a workstation only. Run the audit once from a workstation and
> compare before you rely on AAP results.

## 1. Build the execution environment

The playbooks need `kubernetes.core`, the Python `kubernetes` client and
`cryptography`. Build an execution environment (EE) from
[execution-environment.yml](../execution-environment.yml):

```sh
.venv/bin/pip install ansible-builder
.venv/bin/ansible-builder build -t <registry>/ocp-pqc-ee:<tag> -f execution-environment.yml
podman push <registry>/ocp-pqc-ee:<tag>
```

The base image comes from `registry.redhat.io` and needs a Red Hat login
(`podman login registry.redhat.io`). Set another base in
`execution-environment.yml` if you use your own.

`execution-environment.yml` names minimum versions, not the pinned ones in
`requirements.txt`. Two builds can differ.

## 2. Create the credential

1. Cluster administrator: `oc apply -f rbac/auditor.yaml`
2. Create a token: `oc create token pqc-auditor -n pqc-audit --duration=720h`
   (rotate it before it expires)
3. AAP → Credentials → Add → type **OpenShift or Kubernetes API Bearer Token**:
   API endpoint, the token, and the API CA certificate (enable verification).

## 3. Create the project

AAP → Projects → Add: Source control type Git, URL of this repository.
AAP installs `collections/requirements.yml` on sync. The `v1k0d3n.ocp_pqc`
collection is in the repository next to the playbooks and needs no install.

## 4. Create job templates

| Template | Playbook | Notes |
|---|---|---|
| PQC access check | `access_check.yml` | Run first. Fails when a permission is missing |
| PQC audit | `audit.yml` | Read-only |
| PQC audit, measured | `audit.yml` | Extra variable `pqc_measure: true`. The EE must reach the nodes: [MEASURE.md](MEASURE.md) |

Settings for all three:

- Inventory: add the project as an inventory source with
  `inventory/localhost.yml`. It sets `ansible_connection: local`. A
  `localhost` host you add by hand without that is reached over SSH, and
  the job fails.
- The EE from step 1 and the credential from step 2.
- Extra variables override `config/settings.yml`. `pqc_frameworks` and
  `pqc_profiles` are lists: pass them as YAML extra variables or a
  multiple-choice (multiple select) survey question, never as text.
  `pqc_require_fips` is a boolean.
- Risk acceptances: `config/exceptions.yml` is git-ignored, so a project
  sync does not bring it. Put the file where the job can read it and set
  `pqc_exceptions_file`.

## 5. Results in AAP

- The job output ends with the summary (status per control, open findings).
- `set_stats` publishes `pqc_run_id`, `pqc_cluster_version`, `pqc_summary`
  and `pqc_manifest_sha256` (the hash of `SHA256SUMS.txt`) as job artifacts,
  available to workflow templates and the API.
- Report files are written inside the job container and are lost when the job
  ends. To keep them, set `pqc_report_dir` to a persistent path mounted into
  the EE, or add a workflow step that ships them to your evidence store.
  Where jobs run with podman on an execution node, the mount is Settings →
  Job settings → Paths to expose to isolated jobs. For container groups
  (AAP on OpenShift) this project has not checked how.
- `compare.yml` needs both runs in the same persistent `pqc_report_dir`.

## 6. Schedule it

Schedule the audit job, for example weekly.

`pqc_fail_on_open: true` makes the job fail while any scored finding is
FAIL, ERROR or MANUAL. Today that is every run: the certificate signature
finding has no fix yet, and the ML-KEM findings of `openshift-apiserver`
and `oauth-apiserver` stay MANUAL (they cannot be measured, and only a
FAIL can be risk-accepted). To be told about a change instead, compare
`pqc_summary` between jobs, or run `compare.yml`.
