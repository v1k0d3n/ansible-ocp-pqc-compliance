#!/usr/bin/env bash
# Check the required permissions with plain `oc auth can-i`. Reads the same
# list the Ansible access check uses (roles/access_check/defaults/main.yml).
# Read-only. Usage: scripts/can-i.sh [audit|remediate]
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

PROFILE=${1:-audit}
DEFAULTS=collections/ansible_collections/v1k0d3n/ocp_pqc/roles/access_check/defaults/main.yml
command -v oc >/dev/null || { echo "oc not found" >&2; exit 2; }
[[ -x .venv/bin/python ]] || { echo "No .venv yet. Run: just setup" >&2; exit 2; }

WHO=$(oc whoami 2>&1) || { echo "Not logged in: $WHO" >&2; echo "Run: just login https://api.<cluster>:6443" >&2; exit 2; }
echo "Identity: $WHO"
LINES=$(.venv/bin/python - "$DEFAULTS" "$PROFILE" <<'EOF'
import sys, yaml
reqs = yaml.safe_load(open(sys.argv[1]))["pqc_access_requirements"]
if sys.argv[2] not in reqs:
    sys.exit("unknown profile %s (use: %s)" % (sys.argv[2], ", ".join(reqs)))
for r in reqs[sys.argv[2]]:
    res = r["resource"] + ("." + r["group"] if r["group"] else "")
    res += ("/" + r["name"]) if r.get("name") else ""
    print("|".join([r["verb"], res, r.get("namespace", ""), r["why"]]))  # | is not IFS whitespace: empty fields survive
EOF
) || exit 2

MISSING=0
while IFS='|' read -r verb res ns why; do
  args=("$verb" "$res"); [[ -n $ns ]] && args+=(-n "$ns")
  if ans=$(oc auth can-i "${args[@]}" 2>&1) && [[ $ans == yes* ]]; then
    printf '  yes  oc auth can-i %s\n' "${args[*]}"
  else
    printf '  NO   oc auth can-i %s   (%s)\n' "${args[*]}" "$why"; MISSING=$((MISSING + 1))
  fi
done <<< "$LINES"
echo
if [[ $MISSING -eq 0 ]]; then echo "All $PROFILE permissions granted."; else echo "$MISSING missing. See rbac/ and docs/AUTHENTICATION.md."; fi
exit $(( MISSING > 0 ))
