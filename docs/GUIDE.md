# Guide: who this is for and how to use it

## What this project is

A read-only audit of how ready an OpenShift cluster is for post-quantum
cryptography. It reads the cluster, judges what it finds against a catalog
of controls, and writes reports. It never changes the cluster.

The changes are made with
[ansible-ocp-pqc-remediate](https://github.com/v1k0d3n/ansible-ocp-pqc-remediate).
Its guide:
[docs/GUIDE.md](https://github.com/v1k0d3n/ansible-ocp-pqc-remediate/blob/main/docs/GUIDE.md).

## Who it is for

| You are | You use it to |
|---|---|
| Security, audit or compliance team | Get evidence of the cluster's cryptography: findings with their references, a POA&M, a CBOM, and hashes that prove the files were not changed |
| Platform owner or operations team | See what is open, what a fix disrupts, and which command makes it. Check the result after a change |
| Supply chain or vendor risk team | Judge a vendor's CBOM against dated framework profiles with `just score-cbom`. No cluster needed |

## Who does what

Two projects, two roles. Different people can run them with different
credentials.

| | This project | ansible-ocp-pqc-remediate |
|---|---|---|
| Job | Audit and report | Change and undo |
| Typical owner | Security, audit, compliance | Platform operations |
| Changes the cluster | No | Yes |
| Cluster access | Read-only. A dedicated service account is provided: [AUTHENTICATION.md](AUTHENTICATION.md) | cluster-admin, and SSH to the control-plane nodes for the last TLS step |
| Produces | Reports, POA&M, CBOM, `break-glass.txt` | An etcd backup, the saved state of each step, the change, the rollback |
| Decides | What is open, and how it maps to your frameworks | Whether and when to change, and whether to roll back |

How the two fit together:

- The audit names the fix. Each TLS finding names the step and the command
  in ansible-ocp-pqc-remediate.
- Operations makes the change. That project never marks a finding as fixed.
- The audit confirms it. Only a new audit run changes a finding's status,
  and `just compare` shows what was fixed and what regressed.
- The auditor needs no write access, and the person making the change does
  not write the evidence.

## What you need

- A workstation with RHEL 9 or macOS, Python 3.13 or newer, `oc` and `just`.
- OpenShift 4.x or 5.x. Tested live on 4.22 and 5.0. Hosted control planes
  are not supported.
- A login to the cluster that can read what the audit reads. `just access`
  lists anything missing. For a dedicated read-only identity, a cluster
  administrator applies `rbac/auditor.yaml` once: [AUTHENTICATION.md](AUTHENTICATION.md).
- For `just audit-measure` only: network reach from your workstation to the
  nodes and the router: [MEASURE.md](MEASURE.md).

## How to use it

1. Install and log in:

   ```sh
   just setup
   just login https://api.<cluster>:6443
   just access
   ```

2. Run the audit and open the report:

   ```sh
   just audit
   just open
   ```

3. Store `break-glass.txt` from the run somewhere off the cluster. It holds
   the commands that restore the TLS settings as they were:
   [BREAK-GLASS.md](BREAK-GLASS.md).
4. Give the open findings to the team that changes the cluster. `poam.csv`
   has one row per open finding.
5. After the change, audit again and compare:

   ```sh
   just audit
   just compare
   ```

6. Keep the run folder as evidence. `just verify-report` checks its files
   against their SHA-256 manifest: [REPORTS.md](REPORTS.md).

`just workflow` prints the typical order, including where the fixes are
made. `just` on its own shows a menu.

## What to expect

- An audit takes about a minute on the clusters it was tested on. It only
  reads.
- A cluster on default settings has open findings. The default TLS profile
  still allows TLS 1.2, and ML-KEM exists only in TLS 1.3.
- Some findings have no fix yet. OpenShift does not issue post-quantum
  certificates, so that finding stays open as a vendor dependency.
- Anything the audit cannot read or prove is ERROR or MANUAL, never PASS.
  What each status means: [REPORTS.md](REPORTS.md).
- ML-KEM passes only when it is measured. Configuration alone is MANUAL:
  [COVERAGE.md](COVERAGE.md).
- Reports contain cluster details (hostnames, node and pool names). Treat
  them as internal and never publish them: [SECURITY.md](../SECURITY.md).

## What it does not do

- It does not change the cluster, and it does not fix findings.
- It does not check your workloads, passthrough routes, serving
  certificates or external services. The full list: [COVERAGE.md](COVERAGE.md).
- It does not certify compliance. It checks against published requirements
  and shows the source of each one: [CONTROLS.md](CONTROLS.md),
  [PROFILES.md](PROFILES.md). The judgement stays with your assessor.
- It does not log in to nodes. Proof of an SSH login is `just ssh-verify`
  in ansible-ocp-pqc-remediate.

## Where it runs

| Where | Status |
|---|---|
| Workstation, macOS | Tested live |
| Workstation, RHEL 9 | Setup and every check run in CI. No live run yet |
| Ansible Automation Platform | Playbooks and an execution environment definition are provided. Run in AAP 2.7 on OpenShift: [AAP.md](AAP.md) |

OpenShift versions and what has been tested live:
[DEVELOPMENT.md](DEVELOPMENT.md#what-has-been-tested).

## Questions and changes

- A bug: open an issue. Remove cluster details first.
- A wrong PASS, or secret material in a report: report it privately, not
  in an issue: [SECURITY.md](../SECURITY.md).
- A change: open a pull request. `main` is protected and takes changes
  only through pull requests that pass CI:
  [DEVELOPMENT.md](DEVELOPMENT.md#before-you-open-a-pull-request).
