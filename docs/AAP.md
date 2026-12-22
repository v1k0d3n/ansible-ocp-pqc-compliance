# Ansible Automation Platform

> **Not yet tested in AAP.** The playbooks pass CI on ansible-core 2.16 (the
> AAP 2.5 version) and were run live from a workstation. Run the audit once
> from a workstation and compare before you rely on AAP results.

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
| PQC audit | `audit.yml` | Read-only. Add a survey for `pqc_frameworks`, `pqc_profiles`, `pqc_require_fips` |
| PQC audit, measured | `audit.yml` | Extra variable `pqc_measure: true`. The EE must reach the nodes: [MEASURE.md](MEASURE.md) |

Settings for all three: inventory with `localhost` only, the EE from step 1, the
credential from step 2. Extra variables override `config/settings.yml`.

## 5. Results in AAP

- The job output ends with the summary (status per control, open findings).
- `set_stats` publishes `pqc_run_id`, `pqc_cluster_version`, `pqc_summary`
  and `pqc_manifest_sha256` (the hash of `SHA256SUMS.txt`) as job artifacts,
  available to workflow templates and the API.
- Report files are written inside the job container and are lost when the job
  ends. To keep them, set `pqc_report_dir` to a persistent path mounted into
  the EE (Settings → Job settings → Paths to expose to isolated jobs), or add a
  workflow step that ships them to your evidence store.

## 6. Schedule it

Schedule the audit job (for example weekly) with `pqc_fail_on_open: true` so
a job failure notifies you when scored findings are open.
