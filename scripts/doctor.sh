#!/usr/bin/env bash
# Check that this workstation is ready to run the playbooks. Read-only: it
# changes nothing on the machine or the cluster.
#
# Usage: scripts/doctor.sh [--offline]
#   --offline  skip the cluster checks (login, API reachability)
# Exit: 0 ready, 1 problems found (each with the command that fixes it).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
# SHA-256 of stdin: sha256sum on RHEL and Linux, shasum on macOS.
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; }

OFFLINE=0; [[ ${1:-} == --offline ]] && OFFLINE=1
PROBLEMS=0
ok()   { printf '  ok    %s\n' "$1"; }
bad()  { printf '  FAIL  %s\n        fix: %s\n' "$1" "$2"; PROBLEMS=$((PROBLEMS + 1)); }
warn() { printf '  warn  %s\n' "$1"; }

echo "== virtualenv"
if [[ -x .venv/bin/python ]]; then
  ok ".venv exists ($(.venv/bin/python --version 2>&1))"
  if .venv/bin/python -c 'import sys; sys.exit(0 if sys.prefix != sys.base_prefix else 1)'; then
    ok ".venv is an isolated virtualenv"
  else
    bad ".venv/bin/python is not a virtualenv" "scripts/setup.sh --recreate"
  fi
  want=$({ cat requirements.txt collections/requirements.yml; [[ -f .venv/.pqc-dev ]] && cat requirements-dev.txt config/tools.yml; } | sha256 | cut -d' ' -f1)
  if [[ -f .venv/.pqc-stamp && $(cat .venv/.pqc-stamp) == "$want" ]]; then
    ok "installed packages match the pinned requirements"
  else
    if [[ -f .venv/.pqc-dev ]]; then fix="scripts/setup.sh --dev"; else fix="scripts/setup.sh"; fi
    bad "requirements changed since the last setup" "$fix"
  fi
  for mod in ansible kubernetes cryptography yaml; do
    if .venv/bin/python -c "import $mod" 2>/dev/null; then ok "python module $mod"; else bad "python module $mod missing" "scripts/setup.sh"; fi
  done
  if [[ -d .ansible/collections/ansible_collections/kubernetes/core ]]; then
    ok "collection kubernetes.core $(.venv/bin/python -c 'import json;print(json.load(open(".ansible/collections/ansible_collections/kubernetes/core/MANIFEST.json"))["collection_info"]["version"])')"
  else
    bad "collection kubernetes.core missing" "scripts/setup.sh"
  fi
else
  bad ".venv not found" "scripts/setup.sh   (or: just setup)"
fi

if [[ -n ${VIRTUAL_ENV:-} && $VIRTUAL_ENV != "$PWD/.venv" ]]; then
  warn "another virtualenv is active ($VIRTUAL_ENV); the just recipes use .venv regardless"
fi

echo "== tools"
if command -v oc >/dev/null; then ok "oc $(oc version --client 2>/dev/null | awk '/Client Version/{print $3}')"; else
  warn "oc not found: optional for the playbooks, needed for 'just can-i', login and break-glass"; fi
if command -v just >/dev/null; then ok "just $(just --version | awk '{print $2}')"; else warn "just not found (optional): brew install just"; fi
if command -v openssl >/dev/null; then ok "$(openssl version | cut -d' ' -f1-2) (handshake checks in docs/VERIFY.md need OpenSSL 3.5+)"; fi
if [[ -f .venv/.pqc-dev ]]; then
  want_opa=$(awk '/^  opa:/{f=1} f && /version:/{gsub(/"/,"",$2); print $2; exit}' config/tools.yml)
  if [[ -x .venv/bin/opa ]] && grep -qx "Version: $want_opa" <<<"$(.venv/bin/opa version 2>/dev/null)"; then
    ok "opa $want_opa in .venv/bin (Rego policy tests)"
  else
    bad "opa $want_opa missing from .venv/bin (needed for the Rego tests)" "just tools   (or: .venv/bin/ansible-playbook tools.yml)"
  fi
fi

if [[ $OFFLINE -eq 0 ]]; then
  echo "== cluster"
  KCFG=${K8S_AUTH_KUBECONFIG:-${KUBECONFIG:-$HOME/.kube/config}}
  if [[ -n ${K8S_AUTH_HOST:-} ]]; then
    ok "using K8S_AUTH_HOST / K8S_AUTH_API_KEY from the environment (token auth)"
  elif [[ -f ${KCFG%%:*} ]]; then
    ok "kubeconfig: ${KCFG%%:*}"
  else
    bad "no kubeconfig and no K8S_AUTH_HOST" "oc login --web https://api.<cluster>:6443   (see docs/AUTHENTICATION.md)"
  fi
  if command -v oc >/dev/null; then
    if user=$(oc whoami 2>/dev/null); then
      ok "logged in as $user to $(oc whoami --show-server 2>/dev/null)"
      if v=$(oc get clusterversion version -o jsonpath='{.status.desired.version}' 2>/dev/null) && [[ -n $v ]]; then
        ok "cluster version $v"
      else
        warn "cannot read ClusterVersion: run 'just access' to see which reads are allowed"
      fi
    else
      bad "not logged in (or the token expired)" "oc login --web https://api.<cluster>:6443"
    fi
  fi
fi

echo
if [[ $PROBLEMS -eq 0 ]]; then echo "doctor: ready"; else echo "doctor: $PROBLEMS problem(s)"; fi
exit $(( PROBLEMS > 0 ))
