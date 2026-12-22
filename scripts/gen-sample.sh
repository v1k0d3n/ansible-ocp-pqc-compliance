#!/usr/bin/env bash
# Regenerate docs/sample/ and the README screenshots from synthetic data.
# No cluster is contacted. The sample is an older cluster with legacy TLS
# settings, so the report shows failures, fixes and deadlines.
#
# Usage: scripts/gen-sample.sh
# CI runs it and fails if docs/sample/ changed: regenerate after editing templates.
# Screenshots need Google Chrome or Chromium (CHROME=/path/to/chrome); without
# it only the report files are regenerated.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 2
export PYTHONWARNINGS="ignore:DSA is deprecated" ANSIBLE_CONFIG=$PWD/ansible.cfg

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
.venv/bin/python tests/integration/make_facts.py "$TMP/facts.json" old >/dev/null
.venv/bin/ansible-playbook tests/integration/render.yml -e facts_file="$TMP/facts.json" \
  -e pqc_report_dir="$TMP/reports" -e pqc_run_id=sample >"$TMP/log" 2>&1 || { cat "$TMP/log"; exit 1; }

mkdir -p docs/sample docs/images
for f in report.html report.md findings.json findings.csv poam.csv break-glass.txt cbom.json; do
  install -m 0644 "$TMP/reports/sample/$f" "docs/sample/$f"
done
echo "sample report: docs/sample/"

CHROME=${CHROME:-}
for c in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" google-chrome chromium chromium-browser; do
  [[ -n $CHROME ]] && break
  if [[ -x $c ]] || command -v "$c" >/dev/null 2>&1; then CHROME=$c; fi
done
if [[ -z $CHROME ]] || ! command -v "$CHROME" >/dev/null 2>&1; then
  echo "screenshots skipped (needs Chrome or Chromium)"; exit 0
fi
# Chrome captures each view at its exact size: the top of the page for the
# summary, and a throwaway copy showing only PQC-TLS-04 (TLS 1.1 on ingress).
sed 's|</style>|main > *:not(#PQC-TLS-04) { display: none; }</style>|' docs/sample/report.html >"$TMP/finding.html"
shot() { # theme height page output
  local flag="--blink-settings=preferredColorScheme=1"; [[ $1 == dark ]] && flag="--force-dark-mode"
  "$CHROME" --headless=new --disable-gpu --hide-scrollbars --user-data-dir="$TMP/chrome-$1-$2" "$flag" \
    --window-size="1280,$2" --screenshot="$4" "file://$3" >/dev/null 2>&1
}
for theme in light dark; do
  shot "$theme" 1260 "$PWD/docs/sample/report.html" "docs/images/report-summary-$theme.png"
  shot "$theme" 985 "$TMP/finding.html" "docs/images/report-finding-$theme.png"
done
echo "screenshots: docs/images/ (check they show the summary and PQC-TLS-04)"
