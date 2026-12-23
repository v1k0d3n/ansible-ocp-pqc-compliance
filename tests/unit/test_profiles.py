"""Dated framework profiles judged against a CBOM: dates, evidence gaps, sources."""
import copy
import glob

import pytest
import yaml
from conftest import CERTS, FILES, facts_for, make_raw, pq_param_bom, pq_vendor_bom, pqc

from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils import cbom, profiles

DEFS = [yaml.safe_load(open(f)) for f in sorted(glob.glob(str(FILES / "profiles" / "*.yml")))]
BY_ID = {p["id"]: p for p in DEFS}


def bom_for(raw, platform):
    facts = facts_for(raw)
    return cbom.build_cbom(facts, platform=platform, tool_version="0", surfaces=pqc.surfaces(facts, platform))


def judge(bom, pid, on):
    return profiles.evaluate_profiles(bom, DEFS, [pid], on)[0]


def verdict(result, kind, name, subject=None):
    hits = {r["verdict"] for r in result["results"]
            if r["kind"] == kind and r["name"] == name and (subject is None or r["subject"] == subject)}
    assert len(hits) == 1, (kind, name, hits)
    return hits.pop()


@pytest.fixture(scope="module")
def bom5(platform):
    """5.x named profile: groups X25519MLKEM768, X25519, secp256r1, secp384r1 are in the configuration."""
    return bom_for(make_raw(version="5.0.0", cp_min="VersionTLS13"), platform)


@pytest.fixture(scope="module")
def bom4(platform):
    """4.22 Modern: TLS 1.3 only, groups not in the configuration."""
    return bom_for(make_raw(cp_min="VersionTLS13", ingress_min="VersionTLS13", kubelet_min="VersionTLS13"), platform)


def test_every_profile_is_valid_and_cites_its_sources():
    assert {p["id"] for p in DEFS} == {"nist-ir-8547", "us-federal", "bsi-tr-02102", "eu-pqc-high-risk",
                                       "eu-pqc-medium-risk", "pci-dss-12.3.3"}
    for p in DEFS:
        assert profiles.validate_profile(p) == [], p["id"]


def test_cnsa_is_not_offered_until_its_sources_are_checked():
    assert not any("cnsa" in p["id"] for p in DEFS)


def test_unknown_profile_is_refused(bom4):
    with pytest.raises(ValueError, match="unknown profile"):
        profiles.evaluate_profiles(bom4, DEFS, ["nope"], "2026-12-22")


@pytest.mark.parametrize("pid", sorted(set(BY_ID) - {"pci-dss-12.3.3"}))
def test_missing_groups_are_never_allowed(bom4, pid):
    """4.x: the inventory does not show the TLS 1.3 key exchange, so no profile may pass it."""
    res = judge(bom4, pid, "2026-12-22")
    kex = [r for r in res["results"] if r["kind"] == "key-exchange"]
    assert kex and all(r["verdict"] == "unknown" for r in kex), pid


def test_nist_dates_are_exact(bom5):
    assert verdict(judge(bom5, "nist-ir-8547", "2030-12-31"), "key-exchange", "X25519", "kube-apiserver") == "allowed"
    assert verdict(judge(bom5, "nist-ir-8547", "2031-01-01"), "key-exchange", "X25519", "kube-apiserver") == "deprecated"
    assert verdict(judge(bom5, "nist-ir-8547", "2035-12-31"), "key-exchange", "X25519", "kube-apiserver") == "deprecated"
    assert verdict(judge(bom5, "nist-ir-8547", "2036-01-01"), "key-exchange", "X25519", "kube-apiserver") == "disallowed"
    # The hybrid is approved throughout.
    assert verdict(judge(bom5, "nist-ir-8547", "2040-01-01"), "key-exchange", "X25519MLKEM768",
                   "kube-apiserver") == "allowed"


def test_nist_next_change_is_reported(bom5):
    res = judge(bom5, "nist-ir-8547", "2026-12-22")
    row = next(r for r in res["results"] if r["kind"] == "key-exchange" and r["name"] == "X25519")
    assert row["next"]["date"] == "2031-01-01" and row["next"]["verdict"] == "deprecated"


def test_us_federal_key_establishment_and_signature_deadlines(bom5, platform):
    assert verdict(judge(bom5, "us-federal", "2030-12-31"), "key-exchange", "X25519", "kube-apiserver") == "deprecated"
    assert verdict(judge(bom5, "us-federal", "2031-01-01"), "key-exchange", "X25519", "kube-apiserver") == "disallowed"
    bom = bom_for(make_raw(), platform)
    sig = [r for r in judge(bom, "us-federal", "2031-12-31")["results"] if r["kind"] == "certificate-signature"]
    assert sig and {r["verdict"] for r in sig} == {"deprecated"}
    sig = [r for r in judge(bom, "us-federal", "2032-01-01")["results"] if r["kind"] == "certificate-signature"]
    assert {r["verdict"] for r in sig} == {"disallowed"}


def test_us_federal_tls13_support_deadline(platform):
    bom = bom_for(make_raw(ingress_min="VersionTLS11", ingress_ciphers=["AES128-SHA"]), platform)
    assert verdict(judge(bom, "us-federal", "2030-01-02"), "tls-support", "TLS 1.3 support", "ingress/default") \
        == "deprecated"
    assert verdict(judge(bom, "us-federal", "2030-01-03"), "tls-support", "TLS 1.3 support", "ingress/default") \
        == "disallowed"
    assert verdict(judge(bom, "us-federal", "2026-12-22"), "tls-support", "TLS 1.3 support", "kube-apiserver") \
        == "allowed"


def test_bsi_groups_suites_and_keys(bom5, platform):
    res = judge(bom5, "bsi-tr-02102", "2026-12-22")
    assert verdict(res, "key-exchange", "X25519MLKEM768", "kube-apiserver") == "disallowed"  # not on BSI's list
    assert verdict(res, "key-exchange", "X25519", "kube-apiserver") == "disallowed"
    assert verdict(res, "key-exchange", "secp256r1", "kube-apiserver") == "allowed"
    assert verdict(judge(bom5, "bsi-tr-02102", "2032-01-01"), "key-exchange", "secp256r1", "kube-apiserver") \
        == "disallowed"
    assert verdict(res, "tls-suite", "TLS_CHACHA20_POLY1305_SHA256", "kube-apiserver") == "disallowed"
    assert verdict(res, "tls-suite", "TLS_AES_256_GCM_SHA384", "kube-apiserver") == "allowed"
    certs = judge(bom_for(make_raw(bundles={"openshift-config/x": CERTS["rsa2048"] + CERTS["ecp256"]}), platform),
                  "bsi-tr-02102", "2026-12-22")
    assert verdict(certs, "public-key", "RSA-2048") == "disallowed"  # under 3000 bits
    assert verdict(certs, "public-key", "EC secp256r1") == "allowed"
    assert verdict(certs, "certificate-signature", "sha256WithRSAEncryption") == "disallowed"  # PKCS#1 v1.5
    assert verdict(certs, "certificate-signature", "ecdsa-with-SHA256") == "allowed"


def test_bsi_hybrids_pending_an_rfc_need_review():
    use = {"subject": "x", "kind": "key-exchange", "name": "SecP256r1MLKEM768"}
    use.update(profiles._strip(profiles._group_facts("SecP256r1MLKEM768")))
    res = profiles.judge(BY_ID["bsi-tr-02102"], [use], "2026-12-22")
    assert res["results"][0]["verdict"] == "unknown"


def test_eu_stand_alone_classical_after_2030(bom5):
    assert verdict(judge(bom5, "eu-pqc-high-risk", "2030-12-31"), "key-exchange", "X25519", "kube-apiserver") \
        == "deprecated"
    assert verdict(judge(bom5, "eu-pqc-high-risk", "2031-01-01"), "key-exchange", "X25519", "kube-apiserver") \
        == "disallowed"
    assert verdict(judge(bom5, "eu-pqc-medium-risk", "2031-01-01"), "key-exchange", "X25519", "kube-apiserver") \
        == "deprecated"
    assert verdict(judge(bom5, "eu-pqc-high-risk", "2031-01-01"), "key-exchange", "X25519MLKEM768",
                   "kube-apiserver") == "allowed"


def test_pci_inventory(platform):
    raw = make_raw()
    raw["op_etcd"] = {"failed": False, "failed_when_result": False, "changed": False}
    res = judge(bom_for(raw, platform), "pci-dss-12.3.3", "2026-12-22")
    assert verdict(res, "inventory", "inventory entry", "etcd") == "unknown"  # not read
    assert verdict(res, "inventory", "inventory entry", "sshd/master") == "unknown"  # key exchange not measured
    assert verdict(res, "inventory", "inventory entry", "kube-apiserver") == "allowed"
    assert {m["id"] for m in res["manual"]} == {"monitoring", "plan", "annual-review"}
    assert {r["kind"] for r in res["results"]} == {"inventory"}  # algorithms are out of scope
    # One row per result, listing its services: the item is not repeated as the place.
    assert all(g["name"] == "inventory entry" for g in res["groups"])
    assert len(res["groups"]) == len({(g["verdict"], g["rule"]) for g in res["groups"]})


def test_unmatched_use_is_not_judged_never_allowed():
    use = {"subject": "x", "kind": "key-exchange", "name": "mystery"}
    res = profiles.judge(BY_ID["nist-ir-8547"], [use], "2026-12-22")
    assert res["results"][0]["verdict"] == "not_judged"


def test_vendor_cbom_with_only_algorithms(bom5):
    """A CBOM with no services or certificates is still judged, by each algorithm's primitive."""
    vendor = copy.deepcopy(bom5)
    vendor["services"] = []
    vendor["components"] = [c for c in vendor["components"] if c["cryptoProperties"]["assetType"] == "algorithm"]
    vendor["dependencies"] = [d for d in vendor["dependencies"] if d["ref"].startswith("crypto:algorithm:")]
    assert cbom.check_refs(vendor) == []
    res = judge(vendor, "nist-ir-8547", "2026-12-22")
    kinds = {(r["kind"], r["name"]): r["verdict"] for r in res["results"]}
    assert kinds[("key-exchange", "X25519MLKEM768")] == "allowed"
    assert kinds[("key-exchange", "ML-KEM-768")] == "allowed"
    assert kinds[("algorithm", "AES-256-GCM")] == "allowed"


def test_our_cbom_has_no_standalone_algorithms(bom5):
    uses = profiles.extract_uses(bom5)
    assert not [u for u in uses if u.get("source") == "standalone algorithm"]


def test_grouped_rows_cover_every_result(bom5):
    res = judge(bom5, "bsi-tr-02102", "2026-12-22")
    assert sum(g["uses"] for g in res["groups"]) == len(res["results"])
    assert all(g["count"] == len(g["subjects"]) for g in res["groups"])


def test_suites_and_groups_are_judged_per_tls_version(platform):
    bom = bom_for(make_raw(ingress_min="VersionTLS11", ingress_ciphers=["ECDHE-RSA-AES128-SHA", "AES128-SHA"]),
                  platform)
    rows = [r for r in judge(bom, "bsi-tr-02102", "2026-12-22")["results"]
            if r["subject"] == "ingress/default" and r["kind"] == "tls-suite"]
    assert sorted((r["name"], r.get("version")) for r in rows) == [
        ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "1.1"), ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "1.2"),
        ("TLS_RSA_WITH_AES_128_CBC_SHA", "1.1"), ("TLS_RSA_WITH_AES_128_CBC_SHA", "1.2")]


def test_dependency_order_does_not_change_results(bom5):
    shuffled = copy.deepcopy(bom5)
    for d in shuffled["dependencies"]:
        d["dependsOn"] = list(reversed(d.get("dependsOn", [])))
    shuffled["components"] = list(reversed(shuffled["components"]))
    a, b = judge(bom5, "bsi-tr-02102", "2026-12-22"), judge(shuffled, "bsi-tr-02102", "2026-12-22")
    assert a["results"] == b["results"]


def test_vendor_cbom_with_only_keys_is_judged(platform):
    """A vendor CBOM listing keys with no service or certificate around them."""
    bom = bom_for(make_raw(bundles={"openshift-config/x": CERTS["rsa2048"]}), platform)
    keys = [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "related-crypto-material"]
    algs = {r["ref"] for k in keys for r in k["cryptoProperties"]["relatedCryptoMaterialProperties"].get(
        "relatedCryptographicAssets", [])}
    vendor = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": keys + [
        c for c in bom["components"] if c["bom-ref"] in algs], "dependencies": []}
    res = judge(vendor, "nist-ir-8547", "2026-12-22")
    kinds = {(r["kind"], r["name"]) for r in res["results"]}
    assert ("public-key", "RSA-2048") in kinds
    assert not [r for r in res["results"] if r["kind"] == "algorithm" or r["subject"].startswith("algorithm ")], \
        "a key's own algorithm must not be counted again as a standalone algorithm"


# Outside review finding 3: "post-quantum" is not "approved". Each source
# approves specific algorithms; anything else needs review, never "allowed".
PQ_EXPECTED = {
    #                           nist-ir-8547  us-federal  eu (both)
    "HQC-128":                  ("unknown", "unknown", "unknown"),
    "HQC-256":                  ("unknown", "unknown", "unknown"),
    "FrodoKEM-976":             ("unknown", "unknown", "unknown"),
    "Classic-McEliece-6688128": ("unknown", "unknown", "unknown"),
    "X25519FrodoKEM976":        ("unknown", "unknown", "unknown"),
    "ML-KEM-768":               ("allowed", "allowed", "allowed"),
    "ML-DSA-65":                ("allowed", "allowed", "allowed"),
    "HSS-SHA256-H10":           ("allowed", "unknown", "allowed"),
    "XMSS-SHA2_10_256":         ("allowed", "unknown", "allowed"),
}


@pytest.mark.parametrize("pid,col", [("nist-ir-8547", 0), ("us-federal", 1), ("eu-pqc-high-risk", 2),
                                     ("eu-pqc-medium-risk", 2)])
def test_only_approved_post_quantum_algorithms_are_allowed(pid, col):
    res = judge(pq_vendor_bom(), pid, "2026-12-22")
    got = {r["name"]: r["verdict"] for r in res["results"] if r["name"] in PQ_EXPECTED}
    assert got == {name: v[col] for name, v in PQ_EXPECTED.items()}
    assert {r["verdict"] for r in res["results"] if r["name"] == "FrodoKEM-976 (hybrid part)"} == {"unknown"}


def test_pq_family_names_the_post_quantum_part():
    uses = {u["name"]: u for u in profiles.extract_uses(pq_vendor_bom())}
    assert uses["HQC-256"]["pq_family"] == "HQC"  # by name, no family property
    assert uses["HSS-SHA256-H10"]["pq_family"] == "LMS"
    assert uses["X25519FrodoKEM976"]["pq_family"] == "FrodoKEM" and uses["X25519FrodoKEM976"]["hybrid"] is True
    assert profiles._group_facts("X25519MLKEM768")["pq_family"] == "ML-KEM"


def test_no_profile_allows_post_quantum_by_pq_alone():
    for p in DEFS:
        for rule in p["rules"]:
            m = rule["match"]
            if m.get("pq") is True and any(v["verdict"] == "allowed" for v in rule["verdicts"]):
                pytest.fail("%s rule %s allows anything post-quantum" % (p["id"], rule["id"]))


def test_vendor_cbom_without_metadata_component_is_checked_not_crashed():
    """metadata.component and tools are optional in CycloneDX."""
    bom = pq_vendor_bom()
    assert cbom.check_refs(bom) == []
    bom["dependencies"].append({"ref": "crypto:algorithm:x25519-frodo", "dependsOn": ["crypto:missing"]})
    assert any("crypto:missing" in p for p in cbom.check_refs(bom))


# Only a parameter set the standard defines is approved (FIPS 203 ML-KEM
# 512/768/1024, FIPS 204 ML-DSA 44/65/87, FIPS 205 SLH-DSA SHA2/SHAKE
# 128/192/256 s/f). Anything else, or none recorded, needs evidence.
PARAM_EXPECTED = {
    "ML-KEM-999": "unknown", "ML-KEM-unknown": "unknown", "ML-KEM-768-ipd": "unknown",
    "ML-KEM-768": "unknown",  # parameterSetIdentifier says 1024
    "Vendor KEM": "allowed",  # family ML-KEM, parameterSetIdentifier ML-KEM-1024
    "ML-KEM": "unknown", "ML-DSA-66": "unknown", "ML-DSA-87": "allowed",
    "SLH-DSA-SHAKE-256f": "allowed", "SLH-DSA-SHA2-129s": "unknown", "SLH-DSA": "unknown",
    "X25519MLKEM999": "unknown", "ML-KEM-999 (hybrid part)": "unknown",
    "HQC-128": "unknown", "ML-KEM-512": "allowed",
}


@pytest.mark.parametrize("pid", ["nist-ir-8547", "us-federal", "eu-pqc-high-risk", "eu-pqc-medium-risk"])
def test_only_defined_parameter_sets_are_allowed(pid):
    res = judge(pq_param_bom(), pid, "2026-12-22")
    got = {r["name"]: r["verdict"] for r in res["results"] if r["name"] in PARAM_EXPECTED}
    assert got == PARAM_EXPECTED


def test_parameter_set_problem_is_explained():
    uses = {u["name"]: u for u in profiles.extract_uses(pq_param_bom())}
    assert "ML-KEM-999 is not a parameter set FIPS 203 defines" in uses["ML-KEM-999"]["unknown_detail"]
    assert "SLH-DSA-SHA2-129s is not a parameter set FIPS 205 defines" in uses["SLH-DSA-SHA2-129s"]["unknown_detail"]
    assert "not recorded" in uses["ML-KEM-unknown"]["unknown_detail"]
    assert "different ML-KEM parameter sets" in uses["ML-KEM-768"]["unknown_detail"]
    assert "ML-KEM-999 is not" in uses["X25519MLKEM999"]["unknown_detail"]
    assert "pq_family" not in uses["X25519MLKEM999"] and uses["X25519MLKEM999"]["pq"] is True
    assert "unknown_detail" not in uses["ML-DSA-87"]


def test_component_without_bom_ref_is_judged():
    """A schema-valid component may leave out bom-ref; it must not vanish."""
    names = {u["name"] for u in profiles.extract_uses(pq_param_bom())}
    assert {"HQC-128", "ML-KEM-512"} <= names
    bom = pq_param_bom()
    assert len(profiles.extract_uses(bom)) == len(bom["components"])  # one use each


def test_own_registry_parameter_sets_stay_approved():
    for group in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"):
        f = profiles._group_facts(group)
        assert f["pq_family"] == "ML-KEM" and not f.get("unknown_detail"), group
