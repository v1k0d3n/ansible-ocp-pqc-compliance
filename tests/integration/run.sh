#!/usr/bin/env bash
# Offline render test: four scenarios, reports checked for content, then compare.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONWARNINGS="ignore:DSA is deprecated" ANSIBLE_CONFIG=$PWD/ansible.cfg
OUT=$(mktemp -d); trap 'rm -rf "$OUT"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
sumcheck() { if command -v sha256sum >/dev/null; then sha256sum -c "$1"; else shasum -a 256 -c "$1"; fi; }
for s in baseline old modern measured; do
  .venv/bin/python tests/integration/make_facts.py "$OUT/$s.json" "$s" >/dev/null
  .venv/bin/ansible-playbook tests/integration/render.yml -e facts_file="$OUT/$s.json" \
    -e pqc_report_dir="$OUT/reports" -e pqc_run_id="run-$s" >"$OUT/$s.log" 2>&1 \
    || { cat "$OUT/$s.log"; fail "render $s"; }
done
R=$OUT/reports
B=run-baseline; O=run-old; M=run-modern; X=run-measured
for f in report.html report.md findings.json findings.csv poam.csv evidence.json break-glass.txt cbom.json; do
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
assert st(m, "PQC-TLS-01") == {"PASS"}
kex = {f["subject"]: f["status"] for f in m["findings"] if f["control_id"] == "PQC-KEX-01"}
assert kex["kube-apiserver"] == "PASS" and kex["openshift-apiserver"] == "MANUAL", kex  # measured surfaces only
assert b["summary"]["open_total"] > m["summary"]["open_total"]
PY
grep -q 'SWEET32' "$R/$O/report.md" || fail "old report lacks SWEET32 callout"
grep -q 'CVE-2016-2183' "$R/$O/report.html" || fail "old html lacks CVE"
grep -q '2030-12-31' "$R/$B/report.md" || fail "baseline lacks OMB deadline"
grep -q 'remove","path":"/spec/tlsSecurityProfile' "$R/$B/break-glass.txt" || fail "break-glass lacks restore patch"
head -1 "$R/$B/poam.csv" | grep -q '^poam_id,weakness' || fail "poam header"
[[ $(wc -l < "$R/$B/poam.csv") -gt 5 ]] || fail "poam rows"
grep -q -i 'auths\|PULL-SECRET' -r "$R" && fail "pull secret material in reports"
# Dated profiles: shown in both reports and in findings.json.
grep -q '^## Framework profiles (dated)' "$R/$B/report.md" || fail "md lacks the profiles section"
grep -q 'id="profile-nist-ir-8547"' "$R/$B/report.html" || fail "html lacks the NIST profile"
.venv/bin/python - "$R/$M/findings.json" <<'PY' || fail "profiles in findings.json"
import json, sys
p = {x["id"]: x for x in json.load(open(sys.argv[1]))["profiles"]}
assert list(p) == ["nist-ir-8547", "us-federal", "bsi-tr-02102", "eu-pqc-high-risk"], list(p)
assert all(x["summary"]["unknown"] > 0 for x in p.values()), "4.x TLS 1.3 groups must read as unknown"
PY
# Score a CBOM on its own (any CycloneDX 1.6/1.7), and refuse a broken one.
.venv/bin/ansible-playbook score_cbom.yml -e pqc_cbom_file="$R/$O/cbom.json" -e pqc_report_dir="$OUT/score" \
  -e '{"pqc_profiles": ["nist-ir-8547", "pci-dss-12.3.3"]}' >"$OUT/score.log" 2>&1 || { cat "$OUT/score.log"; fail "score_cbom"; }
S=$(ls -d "$OUT"/score/cbom-score-*)
grep -q 'PCI DSS v4.0.1 requirement 12.3.3' "$S/profiles.md" || fail "score report lacks the PCI profile"
(cd "$S" && sumcheck SHA256SUMS.txt >/dev/null) || fail "score manifest does not verify"
.venv/bin/python -c "import json,sys; b=json.load(open(sys.argv[1])); b['dependencies'].append({'ref':'cluster','dependsOn':['nope']}); json.dump(b,open(sys.argv[2],'w'))" \
  "$R/$O/cbom.json" "$OUT/broken.json"
.venv/bin/ansible-playbook score_cbom.yml -e pqc_cbom_file="$OUT/broken.json" -e pqc_report_dir="$OUT/score2" >"$OUT/score2.log" 2>&1 \
  && fail "score_cbom accepted a CBOM with an undefined reference"
grep -q 'bom-refs: nope' "$OUT/score2.log" || { cat "$OUT/score2.log"; fail "score_cbom refused for the wrong reason"; }
# CBOM: official CycloneDX 1.7 schema and bom-refs, every scenario.
.venv/bin/python scripts/validate-cbom.py "$R/$B/cbom.json" "$R/$O/cbom.json" "$R/$M/cbom.json" "$R/$X/cbom.json" >/dev/null \
  || { .venv/bin/python scripts/validate-cbom.py "$R/$B/cbom.json" "$R/$O/cbom.json" "$R/$M/cbom.json" "$R/$X/cbom.json"; fail "cbom.json invalid"; }
# Handshake measurement: shown in the reports, used by findings, CBOM and profiles.
grep -q '^| Handshake measurement | taken 2026-12-21T00:05:00Z' "$R/$X/report.md" || fail "md lacks the measurement row"
grep -q '^| Handshake measurement | not run (opt-in: just audit-measure)' "$R/$M/report.md" || fail "md: unmeasured run not labeled"
grep -q '^### Measured endpoints' "$R/$X/report.md" || fail "md lacks measured endpoints"
grep -q '<h3>Measured endpoints</h3>' "$R/$X/report.html" || fail "html lacks measured endpoints"
.venv/bin/python - "$R/$M" "$R/$X" <<'PY' || fail "measurement effects"
import json, sys
m, x = [json.load(open(d + "/findings.json")) for d in sys.argv[1:]]
st = {f["id"]: f for f in x["findings"]}
assert st["PQC-KEX-01:kube-apiserver"]["status"] == "PASS" and st["PQC-KEX-01:kube-apiserver"]["observed"].startswith("measured:")
assert st["PQC-SSH-01:sshd/master"]["status"] == "FAIL"
assert st["PQC-SSH-01:sshd/worker"]["status"] == "MANUAL"  # could not measure: never N/A, never PASS
assert st["PQC-KEX-01:openshift-apiserver"]["note"].startswith("Not measured: runs on the pod network")
assert "Confirmed by handshake" in st["PQC-TLS-01:etcd"]["note"]
um = {p["id"]: p["summary"]["unknown"] for p in m["profiles"]}
ux = {p["id"]: p["summary"]["unknown"] for p in x["profiles"]}
assert all(ux[k] < um[k] for k in um), (um, ux)
assert "192.0.2" not in open(sys.argv[2] + "/evidence.json").read()
PY
.venv/bin/python -c "import html.parser,sys; html.parser.HTMLParser().feed(open(sys.argv[1]).read())" "$R/$B/report.html"
# Every in-page link lands on a section, and every control has one, in each scenario.
for s in "$B" "$O" "$M" "$X"; do
  .venv/bin/python - "$R/$s" <<'PY' || fail "report links or control sections ($s)"
import json, re, sys
d = sys.argv[1]
html, md = open(d + "/report.html").read(), open(d + "/report.md").read()
ids = set(re.findall(r'\bid="([^"]+)"', html))
dead = sorted({h for h in re.findall(r'href="#([^"]*)"', html) if h not in ids})
assert not dead, f"dead in-page links: {dead}"
controls = json.load(open(d + "/findings.json"))["summary"]["controls"]
assert controls, "no controls"
missing = [c for c in controls if f'<details class="control" id="{c}"' not in html]
assert not missing, f"html lacks sections: {missing}"
missing = [c for c in controls if not re.search(rf"^### {re.escape(c)}: ", md, re.M)]
assert not missing, f"md lacks sections: {missing}"
PY
done
.venv/bin/ansible-playbook compare.yml -e pqc_report_dir="$R" -e pqc_compare_before="$B" -e pqc_compare_after="$M" >"$OUT/cmp.log" 2>&1 \
  || { cat "$OUT/cmp.log"; fail "compare"; }
grep -q 'PQC-TLS-01:kube-apiserver' "$R/$M/changes-since-$B.md" || fail "compare lacks resolved TLS-01"

# Checksum manifests: every written file listed, verifiable with the system tool.
[[ $(wc -l < "$R/$B/SHA256SUMS.txt") -eq 8 ]] || fail "SHA256SUMS.txt does not list 8 files"
(cd "$R/$B" && sumcheck SHA256SUMS.txt >/dev/null) || fail "SHA256SUMS.txt does not verify"
(cd "$R/$M" && sumcheck "SHA256SUMS-changes-since-$B.txt" >/dev/null) || fail "change manifest does not verify"
grep -q 'SHA-256 of SHA256SUMS.txt: [0-9a-f]\{64\}' "$OUT/modern.log" || fail "manifest hash not shown"
# An edited findings.json is detected, and compare refuses to use it.
chmod u+w "$R/$O/findings.json"; echo ' ' >> "$R/$O/findings.json"
(cd "$R/$O" && sumcheck SHA256SUMS.txt >/dev/null 2>&1) && fail "edited file still verifies"
.venv/bin/ansible-playbook compare.yml -e pqc_report_dir="$R" -e pqc_compare_before="$O" -e pqc_compare_after="$M" >"$OUT/cmp2.log" 2>&1 \
  && fail "compare accepted an edited findings.json"
grep -q 'does not match SHA256SUMS.txt' "$OUT/cmp2.log" || { cat "$OUT/cmp2.log"; fail "compare gave the wrong reason"; }
# Safety refusals: backdated evaluation, reversed comparison.
.venv/bin/ansible-playbook tests/integration/render.yml -e facts_file="$OUT/baseline.json" -e pqc_report_dir="$OUT/r2" \
  -e pqc_run_id=backdated -e pqc_assess_at=2000-01-01 >"$OUT/backdate.log" 2>&1 && fail "backdated evaluation accepted"
grep -q 'earlier than the evidence' "$OUT/backdate.log" || { cat "$OUT/backdate.log"; fail "backdate refused for the wrong reason"; }
.venv/bin/python - "$R/$M/findings.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["collected_at"] = "2099-01-01T00:00:00Z"
open(sys.argv[1] + ".tmp", "w").write(json.dumps(d))
PY
mkdir -p "$OUT/r3/later" "$OUT/r3/earlier"; cp "$R/$M/findings.json.tmp" "$OUT/r3/earlier/findings.json"; cp "$R/$B/findings.json" "$OUT/r3/later/findings.json"
.venv/bin/ansible-playbook compare.yml -e pqc_report_dir="$OUT/r3" -e pqc_compare_before=earlier -e pqc_compare_after=later >"$OUT/rev.log" 2>&1 \
  && fail "reversed comparison accepted"
grep -q 'Swap' "$OUT/rev.log" || { cat "$OUT/rev.log"; fail "reversed comparison refused for the wrong reason"; }
.venv/bin/ansible-playbook compare.yml -e pqc_report_dir="$OUT/r3" >"$OUT/order.log" 2>&1 || { cat "$OUT/order.log"; fail "default compare in r3"; }
grep -q 'run-baseline -> run-modern' "$OUT/order.log" || fail "runs not ordered by collection time"
echo "render test: ok (4 scenarios incl. measured, 8 formats incl. a schema-valid CBOM, dated profiles, CBOM scoring, compare, checksums, refusals)"
