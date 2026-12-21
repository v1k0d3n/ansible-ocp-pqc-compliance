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
for f in report.html report.md findings.json findings.csv poam.csv break-glass.txt; do
  install -m 0644 "$TMP/reports/sample/$f" "docs/sample/$f"
done
echo "sample report: docs/sample/"

CHROME=${CHROME:-}
for c in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" google-chrome chromium chromium-browser; do
  [[ -n $CHROME ]] && break
  if [[ -x $c ]] || command -v "$c" >/dev/null 2>&1; then CHROME=$c; fi
done
if [[ -z $CHROME ]] || ! command -v "$CHROME" >/dev/null 2>&1 || ! command -v sips >/dev/null 2>&1; then
  echo "screenshots skipped (needs Chrome and macOS sips)"; exit 0
fi
for theme in light dark; do
  flag="--blink-settings=preferredColorScheme=1"; [[ $theme == dark ]] && flag="--force-dark-mode"
  "$CHROME" --headless=new --disable-gpu --hide-scrollbars --user-data-dir="$TMP/chrome-$theme" "$flag" \
    --window-size=1280,4200 --screenshot="$TMP/full-$theme.png" "file://$PWD/docs/sample/report.html" >/dev/null 2>&1
  cp "$TMP/full-$theme.png" "docs/images/report-summary-$theme.png"
  sips -c 1260 1280 --cropOffset 0 0 "docs/images/report-summary-$theme.png" >/dev/null
  cp "$TMP/full-$theme.png" "docs/images/report-finding-$theme.png"
  sips -c 1000 1280 --cropOffset 1280 0 "docs/images/report-finding-$theme.png" >/dev/null
done
echo "screenshots: docs/images/ (check the crops still frame the summary and one finding)"
