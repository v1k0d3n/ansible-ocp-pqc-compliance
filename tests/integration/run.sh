#!/usr/bin/env bash
# Offline render test: three scenarios, reports checked for content, then compare.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONWARNINGS="ignore:DSA is deprecated" ANSIBLE_CONFIG=$PWD/ansible.cfg
OUT=$(mktemp -d); trap 'rm -rf "$OUT"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
for s in baseline old modern; do
  .venv/bin/python tests/integration/make_facts.py "$OUT/$s.json" "$s" >/dev/null
  .venv/bin/ansible-playbook tests/integration/render.yml -e facts_file="$OUT/$s.json" \
    -e pqc_report_dir="$OUT/reports" -e pqc_run_id="2026010${#s}T000000Z-$s" >"$OUT/$s.log" 2>&1 \
    || { cat "$OUT/$s.log"; fail "render $s"; }
done
R=$OUT/reports
B=$(ls "$R" | grep baseline); O=$(ls "$R" | grep old); M=$(ls "$R" | grep modern)
for f in report.html report.md findings.json findings.csv poam.csv evidence.json break-glass.txt; do
  [[ -s $R/$B/$f ]] || fail "missing $f"
done
[[ $(stat -c %a "$R/$B/report.html" 2>/dev/null || stat -f %Lp "$R/$B/report.html") == 600 ]] || fail "report mode is not 0600"
.venv/bin/python - "$R/$B/findings.json" "$R/$O/findings.json" "$R/$M/findings.json" <<'PY' || fail "findings content"
import json, sys
b, o, m = (json.load(open(p)) for p in sys.argv[1:4])
st = lambda d, cid: {f["status"] for f in d["findings"] if f["control_id"] == cid}
assert st(b, "PQC-TLS-01") == {"FAIL"}, st(b, "PQC-TLS-01")
assert st(b, "PQC-DAR-01") == {"RISK_ACCEPTED"}
assert "FAIL" in st(o, "PQC-TLS-04") and "FAIL" in st(o, "PQC-TLS-05")
assert st(m, "PQC-TLS-01") == {"PASS"} and st(m, "PQC-KEX-01") == {"PASS"}
assert b["summary"]["open_total"] > m["summary"]["open_total"]
PY
grep -q 'SWEET32' "$R/$O/report.md" || fail "old report lacks SWEET32 callout"
grep -q 'CVE-2016-2183' "$R/$O/report.html" || fail "old html lacks CVE"
grep -q '2030-12-31' "$R/$B/report.md" || fail "baseline lacks OMB deadline"
grep -q 'remove","path":"/spec/tlsSecurityProfile' "$R/$B/break-glass.txt" || fail "break-glass lacks restore patch"
head -1 "$R/$B/poam.csv" | grep -q '^poam_id,weakness' || fail "poam header"
[[ $(wc -l < "$R/$B/poam.csv") -gt 5 ]] || fail "poam rows"
grep -q -i 'auths\|PULL-SECRET' -r "$R" && fail "pull secret material in reports"
.venv/bin/python -c "import html.parser,sys; html.parser.HTMLParser().feed(open(sys.argv[1]).read())" "$R/$B/report.html"
.venv/bin/ansible-playbook compare.yml -e pqc_report_dir="$R" -e pqc_compare_before="$B" -e pqc_compare_after="$M" >"$OUT/cmp.log" 2>&1 \
  || { cat "$OUT/cmp.log"; fail "compare"; }
grep -q 'PQC-TLS-01:kube-apiserver' "$R/$M/changes-since-$B.md" || fail "compare lacks resolved TLS-01"
echo "render test: ok (3 scenarios, 7 formats, compare)"
