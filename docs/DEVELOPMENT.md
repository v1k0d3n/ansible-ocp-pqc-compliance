# Development

## Setup

```sh
just setup-dev                          # adds lint and test tools to .venv
git config core.hooksPath .githooks     # blocks commits that contain secrets
```

To also block your own lab's hostnames and IPs, list them one per line in
`.public-safe-denylist`. The file is git-ignored.

## Before you open a pull request

```sh
just check          # everything CI runs: secret scan, unit tests, lint, syntax, controls doc
tests/integration/run.sh                # renders every report format offline
```

Shell scripts must work in bash 3.2 (macOS default) and bash 5. Run them in
both before you push.

Never commit a real report or anything copied from one. Use the synthetic data
in `tests/` instead.

## Where things live

| Path | What |
|---|---|
| `collections/ansible_collections/v1k0d3n/ocp_pqc/plugins/plugin_utils/pqc.py` | Assessment engine: evidence parsing, checks, summaries, comparison |
| `.../roles/assess/files/catalog.yml` | Controls: checks, rationale, impact, fix, references, deadlines |
| `.../roles/assess/files/frameworks.yml`, `vulnerabilities.yml`, `platform.yml` | Framework references, known weaknesses, OpenShift TLS profiles by version |
| `.../roles/{access_check,discover,assess,report,compare}` | One role per stage of a run |
| `tests/unit/` | Engine tests with synthetic cluster objects |
| `tests/integration/` | Offline end-to-end render of every report format |

After you edit `catalog.yml`, regenerate the controls doc with `just controls`.

## Sample report and screenshots

`docs/sample/` and `docs/images/` are generated from synthetic data. After you
change a report template, regenerate them:

```sh
just sample
```

The screenshots need Google Chrome or Chromium on macOS. Check that the crops
still show the summary and one full finding.

## What has been tested

| Check | Result |
|---|---|
| Unit tests | 97 pass, including regression tests for every false-PASS path two independent reviews found (each fails on the code before its fix) |
| Offline end-to-end | Every report format renders for three cluster states, and comparison works |
| CI | Every ansible-core release from 2.16 (AAP 2.5) to the current one: unit tests, `ansible-test sanity`, syntax check and the offline render test. Lint (ansible-lint production profile, yamllint, shellcheck) on the current release |
| Live, OpenShift 4.22 single-node, TLS hardened | All 24 evidence sources read. TLS, ML-KEM and cipher checks pass on all 10 TLS endpoints, matching live `openssl` handshakes (TLS 1.2 refused, X25519MLKEM768 negotiated). Open findings were correct: etcd encryption off, CA certificates signed with RSA. Two runs compared with no drift. No secret material in the reports |
| Live, partial permissions | Audit run while impersonating an identity that cannot read MachineConfigPools or operator configs (read-only). 8 sources NOT READ, 33 findings ERROR with the API's 403 message, no PASS without evidence. Comparing a full run to it shows 0 resolved, 29 regressed, 10 no longer assessed |
| Live, ML-KEM by handshake | 4.22.25: kube-apiserver, oauth-server, etcd, kube-controller-manager, kube-scheduler, ingress/default, kubelet/master. Not yet: openshift-apiserver, oauth-apiserver, other IngressControllers, worker kubelets (reported MANUAL) |
| Live, OpenShift 5.x | Not yet. 5.x profile data comes from openshift/api release-5.0 |
| Live, multi-node | Not yet |
| AAP job templates | Not yet run in AAP |
