"""Unit tests for the assessment engine. Run: just test  (or .venv/bin/pytest)."""
import json

import pytest
import yaml

from conftest import (CERTS, PULL_SECRET_MARKER, by, data_url, evaluate, facts_for, forbidden, make_raw,
                      pqc, statuses, FILES)

MODERN = {"type": "Modern", "modern": {}}
OLD = {"type": "Old", "old": {}}


# ---------------------------------------------------------------- decoding

@pytest.mark.parametrize("mode,gz", [("base64", False), ("base64", True), ("url", False)])
def test_decode_ignition_source(mode, gz):
    text = "tlsMinVersion: VersionTLS13\n# 100% = ok & more\n"
    src = data_url(text, mode=mode, gz=gz)
    assert pqc.decode_ignition_source(src, "gzip" if gz else None).decode() == text


@pytest.mark.parametrize("src,comp", [("https://x", None), ("data:no-comma", None),
                                      (data_url("x"), "zstd"), (data_url("not gzip"), "gzip")])
def test_decode_ignition_source_rejects_bad_input(src, comp):
    with pytest.raises(ValueError):
        pqc.decode_ignition_source(src, comp)


# ---------------------------------------------------------------- ciphers

@pytest.mark.parametrize("name,expected", [
    ("TLS_AES_128_GCM_SHA256", []),
    ("ECDHE-RSA-AES128-GCM-SHA256", []),
    ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", []),
    ("DES-CBC3-SHA", ["SWEET32", "CBC_PADDING_ORACLE", "SHA1_MAC", "STATIC_RSA_KEX"]),
    ("ECDHE-RSA-AES128-SHA", ["CBC_PADDING_ORACLE", "SHA1_MAC"]),
    ("ECDHE-ECDSA-AES128-SHA256", ["CBC_PADDING_ORACLE"]),
    ("AES128-GCM-SHA256", ["STATIC_RSA_KEX"]),
    ("TLS_RSA_WITH_AES_128_CBC_SHA", ["CBC_PADDING_ORACLE", "SHA1_MAC", "STATIC_RSA_KEX"]),
    ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", ["SWEET32", "CBC_PADDING_ORACLE", "SHA1_MAC", "STATIC_RSA_KEX"]),
])
def test_classify_cipher(name, expected):
    assert sorted(pqc.classify_cipher(name)) == sorted(expected)


def test_every_profile_cipher_in_platform_data_is_classified(platform):
    for major in platform["tls_profiles"].values():
        for name, prof in major.items():
            weak = pqc.weak_ciphers(prof["ciphers"])
            if name in ("Intermediate", "Modern"):
                assert weak == [], (name, weak)
            else:
                assert {w["cipher"] for w in weak} >= {"DES-CBC3-SHA", "AES128-SHA"}


# ---------------------------------------------------------------- facts

def test_facts_never_contain_the_pull_secret():
    facts = facts_for(make_raw())
    assert PULL_SECRET_MARKER not in json.dumps(facts)
    assert "auths" not in json.dumps(facts)


def test_facts_read_kubelet_and_fips_from_rendered_config():
    facts = facts_for(make_raw(kubelet_min="VersionTLS13", fips=True))
    pool = facts["pools"][0]
    assert pool["kubelet"]["min"] == "VersionTLS13" and pool["fips"] is True and pool["error"] is None


def test_facts_gzip_kubelet_conf():
    raw = make_raw()
    from conftest import rendered_mc, ok
    raw["rendered_mc:rendered-master-1"] = ok(rendered_mc("rendered-master-1", "VersionTLS13", gz=True))
    assert facts_for(raw)["pools"][0]["kubelet"]["min"] == "VersionTLS13"


def test_facts_record_read_errors():
    raw = make_raw()
    raw["apiserver"] = forbidden()
    raw["ingresscontrollers"] = {"failed": False, "api_found": False, "resources": []}
    facts = facts_for(raw)
    assert facts["apiserver"] is None and facts["sources"]["apiserver"]["ok"] is False
    assert "403" in facts["sources"]["apiserver"]["error"]
    assert facts["ingresscontrollers"] is None


def test_missing_singleton_is_an_error_not_an_empty_pass():
    raw = make_raw()
    raw["apiserver"] = {"failed": False, "api_found": True, "resources": []}
    facts = facts_for(raw)
    assert facts["apiserver"] is None and facts["sources"]["apiserver"]["error"] == "object not found"


def test_certificates_parsed():
    facts = facts_for(make_raw(bundles={"a/b": CERTS["rsa2048"] + CERTS["ecp256"]}))
    certs = facts["certificates"][0]["certs"]
    assert [c["key_type"] for c in certs] == ["RSA", "EC-secp256r1"]
    assert certs[0]["key_size"] == 2048 and not certs[0]["post_quantum"]


# ---------------------------------------------------------------- inheritance

# Both majors default to Intermediate (openshift/api and library-go, release-4.22 and release-5.0).
@pytest.mark.parametrize("version,expected_min", [("4.22.25", "VersionTLS12"), ("5.0.3", "VersionTLS12")])
def test_platform_default_by_major(platform, version, expected_min):
    raw = make_raw(version=version)
    raw["ingresscontrollers"]["resources"][0]["status"] = {}  # force resolution from spec
    s = [x for x in pqc.surfaces(facts_for(raw), platform) if x["kind"] == "ingress"][0]
    assert s["min"] == expected_min and "platform default" in s["note"]


def test_unknown_version_does_not_guess(platform):
    raw = make_raw(version="garbage")
    raw["ingresscontrollers"]["resources"][0]["status"] = {}
    s = [x for x in pqc.surfaces(facts_for(raw), platform) if x["kind"] == "ingress"][0]
    assert s["min"] is None and s["error"]


def test_explicit_apiserver_profile_is_inherited(platform):
    raw = make_raw(api_profile=MODERN)
    raw["ingresscontrollers"]["resources"][0]["status"] = {}
    s = [x for x in pqc.surfaces(facts_for(raw), platform) if x["kind"] == "ingress"][0]
    assert s["min"] == "VersionTLS13" and "inherits the APIServer profile (Modern)" in s["note"]


# ---------------------------------------------------------------- evaluation

def test_default_422_cluster(catalog, platform):
    f = evaluate(make_raw(), catalog, platform)
    assert set(statuses(f, "PQC-TLS-01").values()) == {"FAIL"}
    assert set(statuses(f, "PQC-KEX-01").values()) == {"FAIL"}
    assert statuses(f, "PQC-TLS-04") and set(statuses(f, "PQC-TLS-04").values()) == {"PASS"}
    assert set(statuses(f, "PQC-TLS-05").values()) == {"PASS"}
    assert by(f, "PQC-CFG-01")[0]["status"] == "FAIL"
    assert by(f, "PQC-DAR-01")[0]["status"] == "FAIL"
    assert "HNDL" in by(f, "PQC-TLS-01")[0]["vulnerabilities"]


def test_tls12_baseline_pass_is_marked_not_pqc_ready(catalog, platform):
    # TLS-04 passing at TLS 1.2 must never read as PQC compliance.
    f = evaluate(make_raw(ingress_min="VersionTLS10"), catalog, platform)
    for x in by(f, "PQC-TLS-04"):
        assert "Not PQC-ready" in (x["note"] or ""), x
    modern = evaluate(make_raw(api_profile=MODERN, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                               kubelet_min="VersionTLS13"), catalog, platform)
    assert [x["note"] for x in by(modern, "PQC-TLS-04")] == [None] * len(by(modern, "PQC-TLS-04"))


def test_fully_modern_422_cluster(catalog, platform):
    raw = make_raw(api_profile=MODERN, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                   kubelet_min="VersionTLS13", encryption="aesgcm")
    f = evaluate(raw, catalog, platform)
    for cid in ("PQC-TLS-01", "PQC-TLS-02", "PQC-TLS-03", "PQC-TLS-04", "PQC-TLS-05"):
        assert set(statuses(f, cid).values()) == {"PASS"}, cid
    # ML-KEM passes only where a handshake was measured (platform.yml mlkem_verified).
    kex = statuses(f, "PQC-KEX-01")
    measured = set(platform["mlkem_verified"]["4.22"])
    assert {k for k, v in kex.items() if v == "PASS"} == measured & set(kex)
    assert {v for k, v in kex.items() if k not in measured} == {"MANUAL"}
    assert by(f, "PQC-CFG-01")[0]["status"] == "PASS"
    assert by(f, "PQC-DAR-01")[0]["status"] == "PASS"


def test_unverified_release_is_manual_not_pass(catalog, platform):
    raw = make_raw(version="4.18.9", api_profile=MODERN, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                   kubelet_min="VersionTLS13")
    assert set(statuses(evaluate(raw, catalog, platform), "PQC-KEX-01").values()) == {"MANUAL"}


def test_old_profile_flags_legacy_tls_and_weak_suites(catalog, platform):
    raw = make_raw(ingress_min="VersionTLS10", ingress_ciphers=["ECDHE-RSA-AES128-GCM-SHA256", "DES-CBC3-SHA", "AES128-SHA"])
    f = evaluate(raw, catalog, platform)
    legacy = by(f, "PQC-TLS-04", "ingress/default")[0]
    assert legacy["status"] == "FAIL" and legacy["severity"] == "critical"
    assert {"LEGACY_TLS", "BEAST"} <= set(legacy["vulnerabilities"])
    weak = by(f, "PQC-TLS-05", "ingress/default")[0]
    assert weak["status"] == "FAIL" and {"SWEET32", "STATIC_RSA_KEX"} <= set(weak["vulnerabilities"])


def test_unreadable_evidence_fails_closed(catalog, platform):
    raw = make_raw()
    for sid in list(raw):
        if sid.startswith("op_") or sid in ("ingresscontrollers", "machineconfigpools", "apiserver"):
            raw[sid] = forbidden()
    f = evaluate(raw, catalog, platform)
    for cid in ("PQC-TLS-01", "PQC-TLS-02", "PQC-TLS-03", "PQC-KEX-01", "PQC-CFG-01", "PQC-DAR-01"):
        assert set(statuses(f, cid).values()) == {"ERROR"}, (cid, statuses(f, cid))
    assert not [x for x in f if x["status"] == "PASS" and x["control_id"].startswith("PQC-TLS")]


def test_machineconfigs_not_read_is_error(catalog, platform):
    raw = {k: v for k, v in make_raw().items() if not k.startswith("rendered_mc:")}
    f = evaluate(raw, catalog, platform)
    assert set(statuses(f, "PQC-TLS-03").values()) == {"ERROR"}
    assert set(statuses(f, "PQC-FIPS-01").values()) == {"ERROR"}


def test_tls_adherence_only_on_5x_with_gate(catalog, platform):
    f4 = evaluate(make_raw(), catalog, platform)
    assert by(f4, "PQC-CFG-02")[0]["status"] == "NOT_APPLICABLE"
    f5 = evaluate(make_raw(version="5.0.3"), catalog, platform)
    assert by(f5, "PQC-CFG-02")[0]["status"] == "NOT_APPLICABLE"
    f5g = evaluate(make_raw(version="5.0.3", gates_enabled=["TLSAdherence"]), catalog, platform)
    assert by(f5g, "PQC-CFG-02")[0]["status"] == "FAIL"
    f5s = evaluate(make_raw(version="5.0.3", gates_enabled=["TLSAdherence"], adherence="StrictAllComponents"),
                   catalog, platform)
    assert by(f5s, "PQC-CFG-02")[0]["status"] == "PASS"


def test_5x_custom_profile_without_mlkem_group_fails(catalog, platform):
    custom = {"type": "Custom", "custom": {"minTLSVersion": "VersionTLS13", "ciphers": ["TLS_AES_128_GCM_SHA256"],
                                           "groups": ["X25519", "secp256r1"]}}
    raw = make_raw(version="5.0.3", api_profile=custom, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                   kubelet_min="VersionTLS13")
    f = evaluate(raw, catalog, platform)
    assert by(f, "PQC-KEX-01", "kube-apiserver")[0]["status"] == "FAIL"


def test_cnsa_only_when_selected(catalog, platform):
    raw = make_raw(api_profile=MODERN, cp_min="VersionTLS13", ingress_min="VersionTLS13", kubelet_min="VersionTLS13")
    assert by(evaluate(raw, catalog, platform), "PQC-KEX-02")[0]["status"] == "NOT_APPLICABLE"
    f = evaluate(raw, catalog, platform, settings={"frameworks": ["cnsa_2_0"]})
    assert set(statuses(f, "PQC-KEX-02").values()) == {"FAIL"}
    custom = {"type": "Custom", "custom": {"minTLSVersion": "VersionTLS13", "ciphers": ["TLS_AES_256_GCM_SHA384"],
                                           "groups": ["SecP384r1MLKEM1024"]}}
    raw5 = make_raw(version="5.0.3", api_profile=custom, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                    kubelet_min="VersionTLS13")
    # Without the TLSGroupPreferences gate custom groups are not applied: FAIL.
    f5 = evaluate(raw5, catalog, platform, settings={"frameworks": ["cnsa_2_0"]})
    assert by(f5, "PQC-KEX-02", "kube-apiserver")[0]["status"] == "FAIL"
    # Correctly configured is still only MANUAL: configuration is not a handshake.
    raw5g = make_raw(version="5.0.3", api_profile=custom, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                     kubelet_min="VersionTLS13", gates_enabled=("TLSGroupPreferences",))
    f5g = evaluate(raw5g, catalog, platform, settings={"frameworks": ["cnsa_2_0"]})
    assert by(f5g, "PQC-KEX-02", "kube-apiserver")[0]["status"] == "MANUAL"
    assert "PASS" not in set(statuses(f5g, "PQC-KEX-02").values())


def test_fips(catalog, platform):
    assert set(statuses(evaluate(make_raw(), catalog, platform), "PQC-FIPS-01").values()) == {"NOT_APPLICABLE"}
    req = {"require_fips": True}
    assert set(statuses(evaluate(make_raw(), catalog, platform, settings=req), "PQC-FIPS-01").values()) == {"FAIL"}
    assert set(statuses(evaluate(make_raw(fips=True), catalog, platform, settings=req), "PQC-FIPS-01").values()) == {"PASS"}
    mixed = evaluate(make_raw(fips={"master": True, "worker": False}), catalog, platform)
    assert set(statuses(mixed, "PQC-FIPS-01").values()) == {"FAIL"}


def test_certificate_controls(catalog, platform):
    raw = make_raw(bundles={"a/strong": CERTS["rsa2048"] + CERTS["ecp256"], "a/weak": CERTS["rsa1024"],
                            "a/old": CERTS["expired"]})
    f = evaluate(raw, catalog, platform)
    assert set(statuses(f, "PQC-PKI-01").values()) == {"FAIL"}
    assert statuses(f, "PQC-PKI-02") == {"a/strong": "PASS", "a/weak": "FAIL", "a/old": "PASS"}
    assert statuses(f, "PQC-PKI-03") == {"a/strong": "PASS", "a/weak": "PASS", "a/old": "FAIL"}


def test_exceptions(catalog, platform):
    exc = [{"control": "PQC-DAR-01", "subject": "apiserver/*", "reason": "Encryption planned for Q2 change window",
            "approved_by": "ISSO", "expires": "2027-06-30"},
           {"control": "PQC-CFG-01", "subject": "*", "reason": "Accepted until the upgrade is scheduled",
            "approved_by": "ISSO", "expires": "2026-01-01"}]
    raw = make_raw()
    raw["op_etcd"] = forbidden()
    exc.append({"control": "PQC-TLS-01", "subject": "etcd", "reason": "Errors must never be accepted silently",
                "approved_by": "ISSO", "expires": "2030-01-01"})
    f = evaluate(raw, catalog, platform, exceptions=exc)
    assert by(f, "PQC-DAR-01")[0]["status"] == "RISK_ACCEPTED"
    expired = by(f, "PQC-CFG-01")[0]
    assert expired["status"] == "FAIL" and "expired" in expired["note"]
    assert by(f, "PQC-TLS-01", "etcd")[0]["status"] == "ERROR"


def test_evaluator_crash_is_error(catalog, platform, monkeypatch):
    monkeypatch.setitem(pqc.EVALUATORS, "encryption_at_rest", lambda ctx: 1 / 0)
    f = evaluate(make_raw(), catalog, platform)
    assert by(f, "PQC-DAR-01")[0]["status"] == "ERROR"


def test_summary_and_compare(catalog, platform):
    before = evaluate(make_raw(), catalog, platform)
    after = evaluate(make_raw(api_profile=MODERN, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                              kubelet_min="VersionTLS13"), catalog, platform)
    s = pqc.summarize(before)
    assert s["controls"]["PQC-TLS-01"] == "OPEN" and s["open_total"] > 0
    assert "PQC-OPS-01" not in s["controls"]  # unscored
    d = pqc.compare(before, after)
    resolved = {r["id"] for r in d["resolved"]}
    assert "PQC-TLS-01:kube-apiserver" in resolved and "PQC-CFG-01:apiserver/cluster" in resolved
    assert not d["regressed"]
    d2 = pqc.compare(after, before)
    assert "PQC-TLS-01:kube-apiserver" in {r["id"] for r in d2["regressed"]}


# ---------------------------------------------------------------- data integrity

def test_catalog_integrity(catalog, platform):
    fws = yaml.safe_load((FILES / "frameworks.yml").read_text())["frameworks"]
    vulns = yaml.safe_load((FILES / "vulnerabilities.yml").read_text())["vulnerabilities"]
    ids = [c["id"] for c in catalog["controls"]]
    assert len(ids) == len(set(ids))
    for c in catalog["controls"]:
        assert c["evaluator"] in pqc.EVALUATORS, c["id"]
        assert c["severity"] in pqc.SEVERITIES, c["id"]
        for key in ("title", "checks", "rationale", "impact"):
            assert c.get(key), (c["id"], key)
        for key in ("summary", "disruption", "rollback"):
            assert c["remediation"].get(key), (c["id"], key)
        for r in c["references"]:
            assert r["framework"] in fws, (c["id"], r)
        for fw in (c.get("applies_to") or {}).get("frameworks", []):
            assert fw in fws
    used = set()
    for name in ("DES-CBC3-SHA", "AES128-SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"):
        used.update(pqc.classify_cipher(name))
    used.update(["HNDL", "LEGACY_TLS", "BEAST", "QUANTUM_SIGNATURE_FORGERY", "WEAK_CLASSICAL_KEY"])
    assert used <= set(vulns), used - set(vulns)
    assert set(platform["default_profile"]) == set(platform["tls_profiles"])


MODERN_ALL = dict(api_profile=MODERN, cp_min="VersionTLS13", ingress_min="VersionTLS13", kubelet_min="VersionTLS13")


def test_fips_cluster_never_passes_mlkem(catalog, platform):
    # Red Hat's FIPS Go toolchain drops every ML-KEM hybrid: a config-based PASS would be false.
    f = evaluate(make_raw(fips=True, **MODERN_ALL), catalog, platform)
    kex = by(f, "PQC-KEX-01")
    assert kex and {x["status"] for x in kex} == {"MANUAL"}
    assert all("FIPS mode is on" in x["note"] for x in kex)
    assert set(statuses(f, "PQC-TLS-01").values()) == {"PASS"}  # TLS 1.3 itself is unaffected


def test_unknown_fips_state_never_passes_mlkem(catalog, platform):
    raw = {k: v for k, v in make_raw(**MODERN_ALL).items() if not k.startswith("rendered_mc:")}
    kex = by(evaluate(raw, catalog, platform), "PQC-KEX-01")
    # Kubelet surfaces have no evidence without the MachineConfigs (ERROR); the rest are MANUAL.
    assert "PASS" not in {x["status"] for x in kex}
    rest = [x for x in kex if not x["subject"].startswith("kubelet/")]
    assert rest and {x["status"] for x in rest} == {"MANUAL"}
    assert all("could not be read" in x["note"] for x in rest)


def test_fips_cluster_never_passes_cnsa(catalog, platform):
    custom = {"type": "Custom", "custom": {"minTLSVersion": "VersionTLS13", "ciphers": ["TLS_AES_256_GCM_SHA384"],
                                           "groups": ["SecP384r1MLKEM1024"]}}
    raw = make_raw(version="5.0.3", api_profile=custom, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                   kubelet_min="VersionTLS13", fips=True, gates_enabled=("TLSGroupPreferences",))
    f = evaluate(raw, catalog, platform, settings={"frameworks": ["cnsa_2_0"]})
    r = by(f, "PQC-KEX-02", "kube-apiserver")[0]
    assert r["status"] == "MANUAL" and "FIPS mode on" in r["note"]
