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

# key|recipe|label   (section headers start with #)
ITEMS='#Start here
1|setup|Set up .venv and dependencies (safe to re-run)
2|doctor|Check workstation, login and cluster
#Cluster access
3|access|Check audit permissions (can-i, read-only)
4|access-remediate|Check permissions to apply the TLS fixes (read-only)
5|can-i|Same audit check with plain oc auth can-i
#Audit (read-only)
6|audit|Run the audit and write reports
7|audit-cnsa|Run the audit including CNSA 2.0
8|audit-fips|Run the audit with FIPS required
9|audit-measure|Run the audit and measure what endpoints accept (opt-in)
10|compare|Compare the two newest runs (fixed / regressed / open)
#Reports
11|reports|List runs
12|open|Open the newest HTML report
13|show|Print the newest Markdown report
14|validate-cbom|Check the newest cbom.json against the CycloneDX schema
15|verify-report|Check the newest run against its SHA-256 manifest
#Develop
16|check|Run the fast CI checks (tests, lint, Rego, public-safety)
17|tools|Install pinned OPA into .venv/bin
18|controls|Regenerate docs/CONTROLS.md'

while true; do
  echo
  echo "${bold}OpenShift PQC compliance${off}"
  status_line
  echo "$ITEMS" | while IFS='|' read -r key recipe label; do
    if [[ $key == \#* ]]; then printf '\n %s%s%s\n' "$bold" "${key#\#}" "$off"; else printf '  %3s) %s\n' "$key" "$label"; fi
  done
  printf '\n    l) login to a cluster   q) quit\n'
  printf '\nChoose: '
  read -r choice || exit 0
  case "$choice" in
    q|Q|"") exit 0 ;;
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
