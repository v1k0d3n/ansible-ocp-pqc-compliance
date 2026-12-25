# OpenShift PQC compliance: run `just` for the menu, `just --list` for all recipes.
# Every Python and Ansible command runs from .venv (created by `just setup`).

set shell := ["bash", "-uc"]
set positional-arguments := true

export ANSIBLE_CONFIG := justfile_directory() / "ansible.cfg"
# ansible-core imports a deprecated DSA helper; hide that noise only.
export PYTHONWARNINGS := "ignore:DSA is deprecated"

venv := justfile_directory() / ".venv/bin"
play := venv / "ansible-playbook"

# Interactive menu (plain list when not on a terminal)
[private]
default:
    @if [[ -t 0 && -t 1 ]]; then scripts/menu.sh; else scripts/menu.sh --workflow; echo; just --list; fi

# Interactive menu
[group('start here')]
menu:
    @scripts/menu.sh

# Show the typical order of work, from setup to compare
[group('start here')]
workflow:
    @scripts/menu.sh --workflow

# Create or update .venv and install pinned dependencies (never touches system Python)
[group('start here')]
setup:
    scripts/setup.sh

# Check workstation, virtualenv, login and cluster reachability (read-only)
[group('start here')]
doctor:
    scripts/doctor.sh

# Log in to a cluster in the browser: just login https://api.<cluster>:6443
[group('cluster access')]
login server:
    oc login --web "$1"

# Show who you are logged in as, and where
[group('cluster access')]
whoami:
    @oc whoami && oc whoami --show-server

# Check the permissions the audit needs (SelfSubjectAccessReview, read-only)
[group('cluster access')]
access: _venv
    {{ play }} access_check.yml

# Check the permissions needed to apply the report's TLS fixes (read-only check)
[group('cluster access')]
access-remediate: _venv
    {{ play }} access_check.yml -e pqc_access_profile=remediate

# Same audit checks with plain `oc auth can-i` (uses your oc login, not Ansible)
[group('cluster access')]
can-i profile="audit": _venv
    scripts/can-i.sh "$1"

# Assess PQC posture and write reports (read-only)
[group('audit')]
audit *args: _venv
    {{ play }} audit.yml "$@"

# Audit and also measure what endpoints accept (connects to nodes and routers; read-only)
[group('audit')]
audit-measure *args: _venv
    {{ play }} audit.yml -e pqc_measure=true "$@"

# Audit including CNSA 2.0 (National Security Systems)
[group('audit')]
audit-cnsa: _venv
    {{ play }} audit.yml -e '{"pqc_frameworks": ["nist_800_53", "nist_800_52", "nist_800_131a", "nist_ir_8547", "fips_203", "fips_204", "fips_205", "omb_m_26_15", "rfc_8996", "cnsa_2_0"]}'

# Audit with FIPS mode scored as required
[group('audit')]
audit-fips: _venv
    {{ play }} audit.yml -e pqc_require_fips=true

# Compare the two newest runs (what was fixed, what regressed)
[group('audit')]
compare *args: _venv
    {{ play }} compare.yml "$@"

# Check a run's files against its SHA256SUMS*.txt manifests (default: newest run)
[group('audit')]
verify-report run="":
    #!/usr/bin/env bash
    set -euo pipefail
    run="{{ run }}"; [[ -n $run ]] || run=$(cat reports/LATEST)
    cd "reports/$run"
    if command -v sha256sum >/dev/null; then sum=(sha256sum -c); else sum=(shasum -a 256 -c); fi
    for m in SHA256SUMS*.txt; do echo "== $m (SHA-256 $("${sum[0]}" $([[ ${sum[0]} == shasum ]] && echo "-a 256") "$m" | cut -d' ' -f1))"; "${sum[@]}" "$m"; done

# Check a run's cbom.json against the CycloneDX 1.7 schema, offline (default: newest run)
[group('audit')]
validate-cbom run="": _venv
    #!/usr/bin/env bash
    set -euo pipefail
    run="{{ run }}"; [[ -n $run ]] || run=$(cat reports/LATEST)
    .venv/bin/python scripts/validate-cbom.py "reports/$run/cbom.json"

# Judge any CycloneDX CBOM (yours or a vendor's) against the dated framework profiles
[group('audit')]
score-cbom file *args: _venv
    {{ play }} score_cbom.yml -e pqc_cbom_file="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")" "${@:2}"

# List audit runs
[group('reports')]
reports:
    @ls -1 reports 2>/dev/null | grep -v LATEST || echo "No runs yet: just audit"

# Download a report an AAP job uploaded to S3 (newest; or: list, <name>)
[group('reports')]
[no-exit-message]
fetch-report *args:
    @scripts/fetch-report.sh "$@"

# Open the newest HTML report
[group('reports')]
open:
    @f="reports/$(cat reports/LATEST 2>/dev/null)/report.html"; [[ -f $f ]] || { echo "No report yet: just audit"; exit 1; }; \
      if command -v open >/dev/null; then open "$f"; elif command -v xdg-open >/dev/null; then xdg-open "$f"; else echo "$f"; fi

# Print the newest Markdown report
[group('reports')]
show:
    @f="reports/$(cat reports/LATEST 2>/dev/null)/report.md"; [[ -f $f ]] && cat "$f" || echo "No report yet: just audit"

# Regenerate docs/CONTROLS.md from the control catalog
[group('develop')]
controls: _venv
    {{ venv }}/python scripts/gen-controls-doc.py

# Unit tests
[group('develop')]
test: _venv
    {{ venv }}/pytest

# Lint YAML, Ansible and shell
[group('develop')]
lint: _venv
    {{ venv }}/yamllint -s .
    {{ venv }}/ansible-lint --offline -q
    @if command -v shellcheck >/dev/null; then shellcheck scripts/*.sh .githooks/pre-commit; else echo "shellcheck not installed: skipped (CI runs it)"; fi

# ansible-test sanity on the collection (slow: builds its own venvs)
[group('develop')]
sanity: _venv
    cd collections/ansible_collections/v1k0d3n/ocp_pqc && {{ venv }}/ansible-test sanity --venv --python "$({{ venv }}/python -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"

# Scan tracked files for secrets and lab details
[group('develop')]
public-safe:
    scripts/check-public-safe.sh

# Rego policy: compile, format, unit tests, data current (needs: just tools)
[group('develop')]
policy-test: _venv
    @[[ -x {{ venv }}/opa ]] || { echo "No .venv/bin/opa. Run: just tools"; exit 1; }
    {{ venv }}/python scripts/gen-policy-data.py --check
    {{ venv }}/opa check --strict policy
    {{ venv }}/opa fmt --fail --list policy >/dev/null || { echo "Run: .venv/bin/opa fmt -w policy"; exit 1; }
    {{ venv }}/opa test policy

# Regenerate policy/data.json after a profile or registry change
[group('develop')]
policy-data: _venv
    {{ venv }}/python scripts/gen-policy-data.py

# Check this project against its companion, ansible-ocp-pqc-remediate (default: ../ansible-ocp-pqc-remediate)
[group('develop')]
companion *args: _venv
    {{ venv }}/python scripts/check-companion.py "$@"

# The fast CI checks (CI also runs sanity, the render test and the sample check)
[group('develop')]
check: public-safe test lint policy-test companion
    {{ venv }}/python scripts/gen-controls-doc.py --check
    {{ play }} --syntax-check access_check.yml audit.yml compare.yml score_cbom.yml tools.yml

# Regenerate docs/sample/ and the README screenshots from synthetic data
[group('develop')]
sample: _venv
    scripts/gen-sample.sh

# Install dev tools too (lint, tests)
[group('develop')]
setup-dev:
    scripts/setup.sh --dev

# Install pinned developer tools (OPA) into .venv/bin, SHA-256 checked
[group('develop')]
tools: _venv
    {{ play }} tools.yml

[private]
_venv:
    @[[ -x {{ play }} ]] || { echo "No .venv yet. Run: just setup"; exit 1; }
