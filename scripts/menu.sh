#!/usr/bin/env bash
# Interactive menu for the just recipes. Works with bash 3.2 and later.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

bold=$(tput bold 2>/dev/null || true); dim=$(tput dim 2>/dev/null || true); off=$(tput sgr0 2>/dev/null || true)

status_line() {
  local venv="not set up" login="not logged in" latest="none"
  [[ -x .venv/bin/ansible-playbook ]] && venv="ready"
  if command -v oc >/dev/null && u=$(oc whoami 2>/dev/null); then login="$u @ $(oc whoami --show-server 2>/dev/null | sed -E 's#^https?://##')"; fi
  [[ -f reports/LATEST ]] && latest=$(cat reports/LATEST)
  printf '%s.venv:%s %s   %scluster:%s %s   %slast run:%s %s\n' "$dim" "$off" "$venv" "$dim" "$off" "$login" "$dim" "$off" "$latest"
}

# The typical order of work. Also printed by `just workflow`.
workflow() {
  cat <<'TEXT'
Typical workflow. The audit only reads from the cluster.

  1. just setup                    install everything into .venv
  2. just login <api-url>          log in (read access is enough)
  3. just access                   permissions the audit needs
  4. just audit                    write the report to reports/<run>/
     just audit-measure            the same, and test what each endpoint really accepts
  5. just open                     read the report
  6. Keep reports/<run>/break-glass.txt off the cluster
  7. Fix what the report lists. The TLS findings are fixed with
     ansible-ocp-pqc-remediate, in this order:
       just etcd-backup            back up first
       just tls-preflight          which steps can run
       just ssh-verify             the way back in if the API stops answering
       just tls-<step>-apply       one step at a time: ingress, kubelet-worker, kubelet-master, api
  8. just audit                    audit again
  9. just compare                  what was fixed, what regressed
TEXT
}
if [[ ${1:-} == --workflow ]]; then workflow; exit 0; fi

# key|recipe|label   (section headers start with #). In the order of the workflow.
ITEMS='#Start here
1|setup|Set up .venv and dependencies (safe to re-run)
2|doctor|Check workstation, login and cluster
#Cluster access
3|access|Check audit permissions (can-i, read-only)
4|can-i|Same audit check with plain oc auth can-i
5|access-remediate|Check permissions to apply the TLS fixes (read-only)
#Audit (read-only)
6|audit|Run the audit and write reports
7|audit-measure|Run the audit and measure what endpoints accept (opt-in)
8|audit-fips|Run the audit with FIPS required
9|audit-cnsa|Run the audit including CNSA 2.0
#Reports
10|open|Open the newest HTML report
11|show|Print the newest Markdown report
12|reports|List runs
13|verify-report|Check the newest run against its SHA-256 manifest
14|validate-cbom|Check the newest cbom.json against the CycloneDX schema
#After a fix (fixes are made with ansible-ocp-pqc-remediate)
15|compare|Compare the two newest runs (fixed / regressed / open)
#Develop
16|check|Run the fast CI checks (tests, lint, Rego, public-safety, companion)
17|tools|Install pinned OPA into .venv/bin
18|controls|Regenerate docs/CONTROLS.md'

while true; do
  echo
  echo "${bold}OpenShift PQC compliance${off}"
  status_line
  echo "$ITEMS" | while IFS='|' read -r key recipe label; do
    if [[ $key == \#* ]]; then printf '\n %s%s%s\n' "$bold" "${key#\#}" "$off"; else printf '  %3s) %s\n' "$key" "$label"; fi
  done
  printf '\n    w) typical workflow   l) login to a cluster   q) quit\n'
  printf '\nChoose: '
  read -r choice || exit 0
  case "$choice" in
    q|Q|"") exit 0 ;;
    w|W)
      echo; workflow
      printf '\n%sPress Enter for the menu%s' "$dim" "$off"; read -r _ ;;
    l|L)
      printf 'API URL (https://api.<cluster>:6443): '; read -r server
      [[ -n $server ]] && just login "$server" ;;
    *)
      recipe=$(echo "$ITEMS" | awk -F'|' -v k="$choice" '$1 == k {print $2}')
      if [[ -z $recipe ]]; then echo "No option $choice"; continue; fi
      echo "${dim}\$ just $recipe${off}"
      just "$recipe"
      printf '\n%sPress Enter for the menu%s' "$dim" "$off"; read -r _ ;;
  esac
done
