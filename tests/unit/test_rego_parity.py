"""The Rego policy (policy/) and profiles.py give the same answer.

Same uses, same results, same grouped rows, for every profile, on dates
either side of each deadline, over test CBOMs built to cover every kind of
use (and some malformed ones). Needs .venv/bin/opa (just tools); in CI a
missing opa fails the test instead of skipping it.
"""
import copy
import glob
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import CERTS, KEYS, facts_for, make_raw, pq_param_bom, pq_vendor_bom, pqc
from test_profiles import DEFS

from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils import cbom, profiles

ROOT = Path(__file__).resolve().parents[2]
OPA = str(ROOT / ".venv/bin/opa") if (ROOT / ".venv/bin/opa").exists() else shutil.which("opa")
DATES = ["2026-12-22", "2029-12-31", "2030-01-01", "2030-12-31", "2031-01-01", "2035-12-31", "2036-01-01"]
IDS = [p["id"] for p in DEFS]

if not OPA:
    if os.environ.get("CI"):
        pytest.fail("opa is missing: CI must install it (ansible-playbook tools.yml)", pytrace=False)
    pytest.skip("opa not installed: run just tools", allow_module_level=True)


def bom_for(raw, platform, facts=None):
    facts = facts or facts_for(raw)
    return cbom.build_cbom(facts, platform=platform, tool_version="0", surfaces=pqc.surfaces(facts, platform))


def rego(bom, tmp_path):
    src = tmp_path / "cbom.json"
    src.write_text(json.dumps(bom))
    query = ('x := {"uses": data.ocp_pqc.profiles.uses, "at": [data.ocp_pqc.profiles.evaluate_at(d, %s) | '
             'some d in %s]}' % (json.dumps(IDS), json.dumps(DATES)))
    out = subprocess.run([OPA, "eval", "--format", "json", "-d", str(ROOT / "policy"), "-i", str(src), query],
                         capture_output=True, text=True, timeout=300, check=True)
    result = json.loads(out.stdout)["result"]
    assert result, "the policy returned nothing (an undefined rule)"
    return result[0]["bindings"]["x"]


def python(bom):
    uses = profiles.extract_uses(bom)
    at = [profiles.evaluate_profiles(bom, DEFS, IDS, d) for d in DATES]
    return json.loads(json.dumps({"uses": uses, "at": at}, default=str))


def corpus(platform):
    """name -> CBOM. Built here so the test needs no cluster."""
    legacy_bundles = {"openshift-config/a": CERTS["rsa1024"], "openshift-config/b": CERTS["ecp256"],
                      "openshift-config/c": CERTS["rsa2048_pss_sha1"], "openshift-config/d": CERTS["expired"]}
    out = {
        "4.22 intermediate": bom_for(make_raw(), platform),
        "4.22 modern": bom_for(make_raw(cp_min="VersionTLS13", ingress_min="VersionTLS13",
                                        kubelet_min="VersionTLS13"), platform),
        "5.0 named groups": bom_for(make_raw(version="5.0.0", cp_min="VersionTLS13"), platform),
        "legacy": bom_for(make_raw(cp_min="VersionTLS10", ingress_min="VersionTLS11", ingress_ciphers=[
            "ECDHE-RSA-AES128-SHA", "DHE-RSA-AES128-SHA", "AES128-SHA", "DES-CBC3-SHA", "ECDHE-RSA-CHACHA20-POLY1305"],
            kubelet_min="VersionTLS11", bundles=legacy_bundles, ssh_keys=[KEYS["ssh_rsa1024"] + " a@example.com"],
            fips=True, ipsec="Full", image_policies=[]), platform),
    }
    sys.path.insert(0, str(ROOT / "tests/integration"))
    facts = facts_for(make_raw(cp_min="VersionTLS13", ingress_min="VersionTLS13", kubelet_min="VersionTLS13"))
    out["measured"] = bom_for(None, platform, facts=_measured(facts))

    b5 = out["5.0 named groups"]
    algs = copy.deepcopy(b5)
    algs["services"] = []
    algs["components"] = [c for c in algs["components"] if c["cryptoProperties"]["assetType"] == "algorithm"]
    algs["dependencies"] = [d for d in algs["dependencies"] if d["ref"].startswith("crypto:algorithm:")]
    out["vendor: algorithms only"] = algs

    keys = copy.deepcopy(out["legacy"])
    keys["services"] = []
    keep = {c["bom-ref"] for c in keys["components"] if c["cryptoProperties"]["assetType"] in
            ("related-crypto-material", "algorithm")}
    keys["components"] = [c for c in keys["components"] if c["bom-ref"] in keep]
    keys["dependencies"] = [d for d in keys["dependencies"] if d["ref"] in keep]
    out["vendor: keys and algorithms"] = keys

    shuffled = copy.deepcopy(out["legacy"])
    shuffled["components"].reverse()
    shuffled["services"].reverse()
    for d in shuffled["dependencies"]:
        d["dependsOn"] = list(reversed(d.get("dependsOn", [])))
    out["legacy, reordered"] = shuffled

    odd = copy.deepcopy(out["legacy"])
    certs = [c for c in odd["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    certs[0]["cryptoProperties"]["certificateProperties"].pop("relatedCryptographicAssets", None)
    certs[0]["cryptoProperties"]["certificateProperties"].pop("signatureAlgorithmRef", None)
    odd["components"].append(copy.deepcopy(odd["components"][0]))  # duplicate bom-ref
    odd["services"].append({"name": "no bom-ref", "description": "x"})
    odd["services"].append({"bom-ref": "svc:other", "name": "other protocol",
                            "properties": [{"name": cbom.PROP + "where-used", "value": "x"}]})
    odd["components"].append({"type": "cryptographic-asset", "name": "IKEv2", "bom-ref": "crypto:protocol:ike",
                              "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"version": "2"}}})
    odd["dependencies"].append({"ref": "svc:other", "dependsOn": ["crypto:protocol:ike", "crypto:missing"]})
    out["malformed parts"] = odd

    out["vendor: post-quantum algorithms"] = pq_vendor_bom()
    out["vendor: parameter sets and no bom-ref"] = pq_param_bom()

    for path in sorted(glob.glob(str(ROOT / "reports/*/cbom.json")))[-2:]:
        # Local only: reports/ is never committed (it holds cluster details).
        out["local report " + Path(path).parent.name] = json.loads(Path(path).read_text())
    return out


def _measured(facts):
    from ansible_collections.v1k0d3n.ocp_pqc.plugins.module_utils.pqc_probe import GROUPS
    std = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1", "secp521r1"]

    def tls(accepted):
        return {"target": "t", "measured_at": "2026-12-21T00:05:00Z", "error": None, "probes": 21,
                "versions": {"TLSv1.3": True, "TLSv1.2": True, "TLSv1.1": False, "TLSv1.0": False},
                "groups_tls13": {g: g in accepted for g in GROUPS}, "groups_tls12": {"x25519": True},
                "chosen_tls13": "X25519MLKEM768", "tls12_auth": "rsa", "inconclusive": {}}
    facts = copy.deepcopy(facts)
    facts["measurements"] = {"measured_at": "2026-12-21T00:05:00Z", "from": "the Ansible controller", "tls": {
        "kube-apiserver": tls(std), "etcd": tls(std + ["SecP384r1MLKEM1024"]), "ingress/default": tls(std[1:]),
        "openshift-apiserver": {"skipped": "runs on the pod network"}}, "ssh": {}}
    return facts


@pytest.fixture(scope="module")
def boms(platform):
    return corpus(platform)


def test_corpus_covers_every_kind_of_use(boms):
    kinds = {u["kind"] for b in boms.values() for u in profiles.extract_uses(b)}
    assert kinds >= {"tls-version", "tls-support", "tls-suite", "key-exchange", "certificate-signature",
                     "public-key", "algorithm", "inventory", "protocol"}
    sources = {u.get("source") for b in boms.values() for u in profiles.extract_uses(b)}
    assert {"standalone key", "standalone algorithm", "TLS group", "certificate", "service key"} <= sources


@pytest.mark.parametrize("name", ["4.22 intermediate", "4.22 modern", "5.0 named groups", "legacy", "measured",
                                  "vendor: algorithms only", "vendor: keys and algorithms", "legacy, reordered",
                                  "malformed parts", "vendor: post-quantum algorithms",
                                  "vendor: parameter sets and no bom-ref"])
def test_rego_matches_python(boms, name, tmp_path):
    assert rego(boms[name], tmp_path) == python(boms[name])


def test_rego_matches_python_on_local_reports(boms, tmp_path):
    local = [n for n in boms if n.startswith("local report")]
    if not local:
        pytest.skip("no reports/*/cbom.json on this machine")
    for name in local:
        assert rego(boms[name], tmp_path) == python(boms[name]), name


def test_data_json_is_current():
    out = subprocess.run([sys.executable, str(ROOT / "scripts/gen-policy-data.py"), "--check"],
                         capture_output=True, text=True, check=False)
    assert out.returncode == 0, out.stdout + out.stderr
