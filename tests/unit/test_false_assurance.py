"""Regression tests: the audit must never report PASS without evidence.

Each test reproduces a false-assurance path found in an independent review
(December 2026) and asserts the corrected behaviour.
"""
import pytest
import yaml

from conftest import CERTS, by, data_url, evaluate, facts_for, forbidden, make_raw, pqc, statuses

MODERN = {"type": "Modern", "modern": {}}
MODERN_ALL = dict(api_profile=MODERN, cp_min="VersionTLS13", ingress_min="VersionTLS13", kubelet_min="VersionTLS13")


def assert_no_pass(findings, cid):
    got = statuses(findings, cid)
    assert "PASS" not in got.values(), (cid, got)
    return got


# -------------------------------------------------------------- failed reads

def test_forbidden_list_reads_are_errors_not_empty(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    for sid in ("clusteroperators", "ingresscontrollers", "machineconfigpools", "kubeletconfigs", "nodes"):
        raw[sid] = forbidden()
    facts = facts_for(raw)
    for sid in ("clusteroperators", "ingresscontrollers", "machineconfigpools"):
        assert facts["sources"][sid]["ok"] is False and "403" in facts["sources"][sid]["error"]
    f = evaluate(raw, catalog, platform, settings={"require_fips": True})
    for cid in ("PQC-OPS-01", "PQC-TLS-02", "PQC-TLS-03", "PQC-FIPS-01", "PQC-OPS-02"):
        assert set(statuses(f, cid).values()) == {"ERROR"}, (cid, statuses(f, cid))


def test_forbidden_single_read_reports_the_real_error(catalog, platform):
    raw = make_raw()
    raw["apiserver"] = forbidden()
    src = facts_for(raw)["sources"]["apiserver"]
    assert src["ok"] is False and "403" in src["error"]


def test_result_without_resources_is_a_failed_read():
    raw = make_raw()
    raw["nodes"] = {"changed": False}  # no failed flag, no resources
    assert facts_for(raw)["sources"]["nodes"]["ok"] is False


def test_read_errors_drop_headers_and_tracebacks():
    # Shape captured from kubernetes.core 7.0.0 on a 403; IDs and paths replaced.
    msg = ("Exception '403\nReason: Forbidden\nHTTP response headers: HTTPHeaderDict({'Audit-Id': "
           "'00000000-0000-0000-0000-000000000000', 'X-Kubernetes-Pf-Flowschema-Uid': 'x'})\n"
           'HTTP response body: {"kind":"Status","message":"nodes is forbidden: User \\"u\\" cannot list '
           'resource \\"nodes\\"","reason":"Forbidden"}\n\nOriginal traceback: \n  File '
           '"/home/someone/project/.venv/lib/python3/site-packages/kubernetes/client.py", line 1\n'
           "' raised while trying to get resource")
    raw = make_raw()
    raw["nodes"] = {"failed": False, "failed_when_result": False, "changed": False, "msg": msg}
    err = facts_for(raw)["sources"]["nodes"]["error"]
    assert err == '403 Forbidden: nodes is forbidden: User "u" cannot list resource "nodes"'
    assert "/home/" not in pqc.read_error("kubeconfig /home/someone/.kube/config: missing")


# ------------------------------------------------------- empty but readable

def test_no_pools_is_an_error(catalog, platform):
    f = evaluate(make_raw(pools=()), catalog, platform, settings={"require_fips": True})
    for cid in ("PQC-TLS-03", "PQC-FIPS-01", "PQC-OPS-02"):
        assert set(statuses(f, cid).values()) == {"ERROR"}, cid


def test_no_ingresscontrollers_is_an_error(catalog, platform):
    raw = make_raw()
    raw["ingresscontrollers"]["resources"] = []
    assert set(statuses(evaluate(raw, catalog, platform), "PQC-TLS-02").values()) == {"ERROR"}


def test_no_clusteroperators_is_an_error(catalog, platform):
    raw = make_raw()
    raw["clusteroperators"]["resources"] = []
    assert by(evaluate(raw, catalog, platform), "PQC-OPS-01")[0]["status"] == "ERROR"


# ------------------------------------------------------------------ ciphers

def test_missing_cipher_list_is_manual(catalog, platform):
    raw = make_raw()
    raw["op_kubeapiserver"]["resources"][0]["spec"]["observedConfig"]["servingInfo"].pop("cipherSuites")
    r = by(evaluate(raw, catalog, platform), "PQC-TLS-05", "kube-apiserver")[0]
    assert r["status"] == "MANUAL"


def test_kubelet_without_cipher_suites_is_manual(catalog, platform):
    raw = make_raw()
    mc = raw["rendered_mc:rendered-worker-1"]["resources"][0]
    for entry in mc["spec"]["config"]["storage"]["files"]:
        if entry["path"] == "/etc/kubernetes/kubelet.conf":
            entry["contents"]["source"] = data_url(yaml.safe_dump({"tlsMinVersion": "VersionTLS12"}))
    r = by(evaluate(raw, catalog, platform), "PQC-TLS-05", "kubelet/worker")[0]
    assert r["status"] == "MANUAL"


def test_tls13_surface_without_cipher_list_still_passes_cipher_check(catalog, platform):
    # At a TLS 1.3 minimum no TLS 1.2 suite can be negotiated, list or not.
    raw = make_raw(**MODERN_ALL)
    raw["op_etcd"]["resources"][0]["spec"]["observedConfig"]["servingInfo"].pop("cipherSuites")
    assert by(evaluate(raw, catalog, platform), "PQC-TLS-05", "etcd")[0]["status"] == "PASS"


def test_unknown_tls_version_is_an_error_everywhere(catalog, platform):
    raw = make_raw()
    raw["op_etcd"]["resources"][0]["spec"]["observedConfig"]["servingInfo"]["minTLSVersion"] = "VersionTLS99"
    f = evaluate(raw, catalog, platform)
    for cid in ("PQC-TLS-01", "PQC-TLS-04", "PQC-TLS-05", "PQC-KEX-01"):
        assert by(f, cid, "etcd")[0]["status"] == "ERROR", cid


# ------------------------------------------------------------- certificates

def test_bundle_without_certificates_is_an_error(catalog, platform):
    f = evaluate(make_raw(bundles={"ns/x": "this is not a certificate"}), catalog, platform)
    for cid in ("PQC-PKI-01", "PQC-PKI-02", "PQC-PKI-03"):
        assert by(f, cid, "ns/x")[0]["status"] == "ERROR", cid


def test_partially_unparseable_bundle_never_passes(catalog, platform):
    bad = "-----BEGIN CERTIFICATE-----\nMIIBAAAA\n-----END CERTIFICATE-----\n"
    f = evaluate(make_raw(bundles={"ns/x": CERTS["rsa2048"] + "\n" + bad}), catalog, platform)
    for cid in ("PQC-PKI-02", "PQC-PKI-03"):
        r = by(f, cid, "ns/x")[0]
        assert r["status"] == "MANUAL" and "unparseable" in r["note"], (cid, r)


def test_truncated_bundle_never_passes(catalog, platform):
    pem = "\n".join([CERTS["rsa2048"]] * pqc.MAX_CERTS_PER_BUNDLE + [CERTS["rsa1024"]])
    r = by(evaluate(make_raw(bundles={"ns/x": pem}), catalog, platform), "PQC-PKI-02", "ns/x")[0]
    assert r["status"] == "MANUAL" and "only the first" in r["note"]


def test_other_pem_blocks_are_reported():
    b = pqc.parse_cert_bundle(CERTS["rsa2048"] + "\n-----BEGIN TRUSTED CERTIFICATE-----\nAA\n-----END TRUSTED CERTIFICATE-----\n", "x")
    assert "another type" in b["error"]


# -------------------------------------------------- inferred and changing evidence

def test_ingress_inferred_from_spec_is_not_a_pass(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    raw["ingresscontrollers"]["resources"][0].pop("status")
    f = evaluate(raw, catalog, platform)
    for cid in ("PQC-TLS-02", "PQC-KEX-01"):
        r = by(f, cid, "ingress/default")[0]
        assert r["status"] == "MANUAL" and "inferred" in r["note"], (cid, r)


def test_pool_mid_update_is_not_a_pass(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    for p in raw["machineconfigpools"]["resources"]:
        if p["metadata"]["name"] == "worker":
            p["spec"]["configuration"]["name"] = "rendered-worker-2"
            p["status"]["updatedMachineCount"] = 1
    f = evaluate(raw, catalog, platform)
    for cid in ("PQC-TLS-03", "PQC-KEX-01"):
        r = by(f, cid, "kubelet/worker")[0]
        assert r["status"] == "MANUAL" and "updating" in r["note"], (cid, r)
    assert by(f, "PQC-TLS-03", "kubelet/master")[0]["status"] == "PASS"


def test_node_on_other_config_is_not_a_pass(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    raw["nodes"]["resources"].append({"metadata": {"name": "w1", "labels": {"node-role.kubernetes.io/worker": ""},
                                                   "annotations": {pqc.CURRENT_CONFIG_ANNOTATION: "rendered-worker-0"}}})
    r = by(evaluate(raw, catalog, platform), "PQC-TLS-03", "kubelet/worker")[0]
    assert r["status"] == "MANUAL" and "w1" in r["note"]


def test_unsupported_config_overrides_block_a_pass(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    raw["op_kubeapiserver"]["resources"][0]["spec"]["unsupportedConfigOverrides"] = {
        "servingInfo": {"minTLSVersion": "VersionTLS12"}}
    r = by(evaluate(raw, catalog, platform), "PQC-TLS-01", "kube-apiserver")[0]
    assert r["status"] == "MANUAL" and "unsupportedConfigOverrides" in r["note"]


def test_fips_field_missing_is_unknown_not_off(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    for k in raw:
        if k.startswith("rendered_mc:"):
            raw[k]["resources"][0]["spec"].pop("fips")
    assert pqc.fips_state(facts_for(raw)) == "unknown"
    assert_no_pass(evaluate(raw, catalog, platform), "PQC-KEX-01")


def test_kubeletconfig_match_expressions_are_evaluated(platform):
    raw = make_raw(version="5.0.1")
    raw["kubeletconfigs"]["resources"] = [{
        "metadata": {"name": "old-workers"},
        "spec": {"tlsSecurityProfile": {"type": "Old", "old": {}},
                 "machineConfigPoolSelector": {"matchExpressions": [{
                     "key": "pools.operator.machineconfiguration.openshift.io/worker", "operator": "Exists"}]}}}]
    s = [x for x in pqc.surfaces(facts_for(raw), platform) if x["surface"] == "kubelet/worker"][0]
    assert "KubeletConfig profile Old" in s["note"]


# ------------------------------------------------------------- CNSA 2.0

def _custom(min_tls, groups):
    return {"type": "Custom", "custom": {"minTLSVersion": min_tls, "ciphers": ["TLS_AES_256_GCM_SHA384"], "groups": groups}}


def test_cnsa_fails_at_tls12(catalog, platform):
    raw = make_raw(version="5.0.1", api_profile=_custom("VersionTLS12", ["SecP384r1MLKEM1024"]),
                   gates_enabled=("TLSGroupPreferences",))
    f = evaluate(raw, catalog, platform, settings={"frameworks": ["cnsa_2_0"]})
    assert by(f, "PQC-KEX-02", "kube-apiserver")[0]["status"] == "FAIL"


def test_cnsa_fails_with_classical_groups_alongside(catalog, platform):
    raw = make_raw(version="5.0.1", api_profile=_custom("VersionTLS13", ["X25519", "SecP384r1MLKEM1024"]),
                   gates_enabled=("TLSGroupPreferences",), **{k: v for k, v in MODERN_ALL.items() if k != "api_profile"})
    f = evaluate(raw, catalog, platform, settings={"frameworks": ["cnsa_2_0"]})
    r = by(f, "PQC-KEX-02", "kube-apiserver")[0]
    assert r["status"] == "FAIL" and "X25519" in r["observed"]


def test_cnsa_never_passes(catalog, platform):
    raw = make_raw(version="5.0.1", api_profile=_custom("VersionTLS13", ["SecP384r1MLKEM1024"]),
                   gates_enabled=("TLSGroupPreferences",), **{k: v for k, v in MODERN_ALL.items() if k != "api_profile"})
    f = evaluate(raw, catalog, platform, settings={"frameworks": ["cnsa_2_0"]})
    assert set(assert_no_pass(f, "PQC-KEX-02").values()) == {"MANUAL"}


# ------------------------------------------------------ platform data

def test_unverified_5x_release_is_manual(catalog, platform):
    assert "5.1" not in platform["mlkem_verified"]
    f = evaluate(make_raw(version="5.1.0", **MODERN_ALL), catalog, platform)
    assert set(statuses(f, "PQC-KEX-01").values()) == {"MANUAL"}
    r = by(f, "PQC-KEX-01", "kube-apiserver")[0]
    assert r["observed"] == "TLS 1.3 only; ML-KEM on 5.1 not verified for this surface"


def test_reference_test_on_5_0_is_still_manual(catalog, platform):
    """5.0 is in mlkem_verified. That is context in the note, never a PASS."""
    f = evaluate(make_raw(version="5.0.6", **MODERN_ALL), catalog, platform)
    assert set(statuses(f, "PQC-KEX-01").values()) == {"MANUAL"}
    for surface in platform["mlkem_verified"]["5.0"]:
        for r in by(f, "PQC-KEX-01", surface):
            assert r["observed"] == "TLS 1.3 only; not measured on this cluster"
            assert "on 5.0, not on this cluster" in r["note"]
    for surface in ("openshift-apiserver", "oauth-apiserver"):  # not in mlkem_verified
        r = by(f, "PQC-KEX-01", surface)[0]
        assert r["observed"] == "TLS 1.3 only; ML-KEM on 5.0 not verified for this surface"


def test_5x_default_profile_is_intermediate(platform):
    assert platform["default_profile"]["5"] == "Intermediate"


# ------------------------------------------------------------- encryption

def test_encryption_requested_but_not_complete_fails(catalog, platform):
    f = evaluate(make_raw(encryption="aesgcm", encryption_reason="EncryptionInProgress"), catalog, platform)
    r = by(f, "PQC-DAR-01")[0]
    assert r["status"] == "FAIL" and "not complete" in r["observed"]


def test_encryption_condition_missing_is_not_a_pass(catalog, platform):
    raw = make_raw(encryption="aesgcm")
    for sid in ("op_kubeapiserver", "op_openshiftapiserver", "op_authentication"):
        raw[sid]["resources"][0].pop("status")
    assert by(evaluate(raw, catalog, platform), "PQC-DAR-01")[0]["status"] != "PASS"


def test_encryption_complete_passes(catalog, platform):
    assert by(evaluate(make_raw(encryption="aesgcm"), catalog, platform), "PQC-DAR-01")[0]["status"] == "PASS"


# ------------------------------------------------------------- comparison

def test_compare_scope_change_is_not_resolved(catalog, platform):
    raw = make_raw(version="5.0.1")
    before = evaluate(raw, catalog, platform, settings={"frameworks": ["cnsa_2_0"]})
    after = evaluate(raw, catalog, platform, settings={"frameworks": []})
    d = pqc.compare(before, after)
    assert not [r for r in d["resolved"] if r["id"].startswith("PQC-KEX-02")]
    assert [r for r in d["no_longer_assessed"] if r["id"].startswith("PQC-KEX-02")]


def test_compare_read_failure_is_not_resolved(catalog, platform):
    before = evaluate(make_raw(), catalog, platform)
    raw2 = make_raw()
    raw2["machineconfigpools"] = forbidden()
    d = pqc.compare(before, evaluate(raw2, catalog, platform))
    assert not [r for r in d["resolved"] if r["id"].startswith("PQC-TLS-03")]
    assert any(r["id"] == "PQC-TLS-03:kubelet/worker" for r in d["no_longer_assessed"])
    assert any(f["id"] == "PQC-TLS-03:kubelet" and f["status"] == "ERROR" for f in d["new"])


def test_compare_lists_passing_findings_that_disappear(catalog, platform):
    before = evaluate(make_raw(), catalog, platform)
    raw2 = make_raw()
    raw2["machineconfigpools"] = forbidden()
    d = pqc.compare(before, evaluate(raw2, catalog, platform))
    gone = {r["id"]: r["before"] for r in d["no_longer_assessed"]}
    assert gone.get("PQC-OPS-02:pool/master") == "PASS"


def test_compare_risk_acceptance_is_not_resolved(catalog, platform):
    raw = make_raw()
    exc = [{"control": "PQC-TLS-01", "subject": "*", "reason": "x" * 20, "approved_by": "a", "expires": "2027-06-01"}]
    d = pqc.compare(evaluate(raw, catalog, platform), evaluate(raw, catalog, platform, exceptions=exc))
    assert not [r for r in d["resolved"] if r["id"].startswith("PQC-TLS-01")]
    assert [r for r in d["accepted"] if r["id"].startswith("PQC-TLS-01")]


# ------------------------------------------------------------- exceptions

def test_date_only_expiry_lasts_through_that_day(catalog, platform):
    exc = [{"control": "PQC-TLS-01", "subject": "*", "reason": "x" * 20, "approved_by": "a", "expires": "2026-12-21"}]
    raw = make_raw()
    noon = evaluate(raw, catalog, platform, exceptions=exc, now="2026-12-21T12:00:00Z")
    assert set(statuses(noon, "PQC-TLS-01").values()) == {"RISK_ACCEPTED"}
    next_day = evaluate(raw, catalog, platform, exceptions=exc, now="2026-12-22T00:00:00Z")
    assert set(statuses(next_day, "PQC-TLS-01").values()) == {"FAIL"}


# ------------------------------------------------------------- output safety

def test_manifest_entry_lookup():
    from ansible_collections.v1k0d3n.ocp_pqc.plugins.filter.pqc import pqc_manifest_entry
    h = "a" * 64
    text = f"{'b' * 64}  findings.json.bak\n{h}  findings.json\n"
    assert pqc_manifest_entry(text, "findings.json") == h
    assert pqc_manifest_entry(text, "evidence.json") == ""
    assert pqc_manifest_entry(None, "findings.json") == ""
    assert pqc_manifest_entry("zz  findings.json", "findings.json") == ""


def test_csv_cells_cannot_be_formulas():
    from ansible_collections.v1k0d3n.ocp_pqc.plugins.filter.pqc import pqc_csv_row
    row = pqc_csv_row(['=HYPERLINK("http://x")', "+1", "-2", "@a", "safe"])
    assert row.startswith("\"'=HYPERLINK") and ",'+1,'-2,'@a,safe" in row


# ---------------------------------------------- second independent review

def _two_ingresscontrollers(raw):
    import copy
    ic = copy.deepcopy(raw["ingresscontrollers"]["resources"][0])
    ic["metadata"]["name"] = "sharded"
    raw["ingresscontrollers"]["resources"].append(ic)
    return raw


def test_mlkem_never_passes_from_the_reference_test(catalog, platform):
    """Outside review finding 1: the project's own reference handshake is not
    evidence about this cluster. Without a measurement, every surface is MANUAL."""
    raw = _two_ingresscontrollers(make_raw(**MODERN_ALL))
    f = evaluate(raw, catalog, platform)
    assert set(statuses(f, "PQC-KEX-01").values()) == {"MANUAL"}
    for surface in ("kube-apiserver", "etcd", "ingress/default", "kubelet/master"):  # in mlkem_verified
        r = by(f, "PQC-KEX-01", surface)[0]
        assert "not on this cluster" in r["note"] and r["observed"] == "TLS 1.3 only; not measured on this cluster"


def test_mlkem_custom_groups_without_x25519mlkem768_are_manual(catalog, platform):
    prof = {"type": "Custom", "custom": {"minTLSVersion": "VersionTLS13", "ciphers": ["TLS_AES_128_GCM_SHA256"],
                                         "groups": ["SecP256r1MLKEM768"]}}
    raw = make_raw(api_profile=prof, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                   kubelet_min="VersionTLS13", gates_enabled=("TLSGroupPreferences",))
    r = by(evaluate(raw, catalog, platform), "PQC-KEX-01", "kube-apiserver")[0]
    assert r["status"] == "MANUAL" and "SecP256r1MLKEM768" in r["observed"]


def test_control_plane_rollout_is_not_a_pass(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    raw["op_kubeapiserver"]["resources"][0]["status"] = {
        "latestAvailableRevision": 12,
        "nodeStatuses": [{"nodeName": "m0", "currentRevision": 11, "targetRevision": 12}],
        "conditions": [{"type": "NodeInstallerProgressing", "status": "True"}]}
    r = by(evaluate(raw, catalog, platform), "PQC-TLS-01", "kube-apiserver")[0]
    assert r["status"] == "MANUAL" and "rollout in progress" in r["note"]


def test_settled_control_plane_still_passes(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    raw["op_kubeapiserver"]["resources"][0]["status"] = {
        "latestAvailableRevision": 12, "nodeStatuses": [{"nodeName": "m0", "currentRevision": 12, "targetRevision": 0}],
        "conditions": [{"type": "NodeInstallerProgressing", "status": "False"}]}
    assert by(evaluate(raw, catalog, platform), "PQC-TLS-01", "kube-apiserver")[0]["status"] == "PASS"


def test_unreadable_nodes_block_kubelet_pass(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    raw["nodes"] = forbidden()
    r = by(evaluate(raw, catalog, platform), "PQC-TLS-03", "kubelet/master")[0]
    assert r["status"] == "MANUAL" and "node list unreadable" in r["note"]


def test_missing_machine_counts_block_kubelet_pass(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    for p in raw["machineconfigpools"]["resources"]:
        p["status"].pop("updatedMachineCount", None)
    assert by(evaluate(raw, catalog, platform), "PQC-TLS-03", "kubelet/master")[0]["status"] == "MANUAL"


def test_assessment_cannot_be_backdated(catalog, platform):
    import pytest
    exc = [{"control": "PQC-TLS-01", "subject": "*", "reason": "x" * 20, "approved_by": "a", "expires": "2025-01-31"}]
    with pytest.raises(ValueError, match="earlier than the evidence"):
        evaluate(make_raw(), catalog, platform, exceptions=exc, now="2025-01-01T00:00:00Z")


def test_same_configmap_twice_gets_distinct_subjects(catalog, platform):
    raw = make_raw(bundles={"ns/cm": CERTS["rsa1024"]})
    raw["cm:ns/cm"]["resources"][0]["data"]["other.crt"] = CERTS["rsa2048"]
    facts = pqc.build_facts(raw, bundles=[{"source": "ns/cm", "key": "ca-bundle.crt"},
                                          {"source": "ns/cm", "key": "other.crt"}])
    f = pqc.evaluate(facts, catalog, platform, now="2026-12-21T00:00:00Z")
    st = {x["subject"]: x["status"] for x in f if x["control_id"] == "PQC-PKI-02"}
    assert st == {"ns/cm/ca-bundle.crt": "FAIL", "ns/cm/other.crt": "PASS"}


def test_compare_refuses_duplicate_ids():
    import pytest
    dup = [{"id": "X:a", "status": "FAIL", "title": "t", "subject": "a"}] * 2
    with pytest.raises(ValueError):
        pqc.compare(dup, dup)


def test_feature_gates_come_from_the_running_version_only(catalog, platform):
    raw = make_raw(version="4.22.25", adherence="StrictAllComponents")
    raw["featuregate"]["resources"][0]["status"]["featureGates"] = [
        {"version": "4.22.25", "enabled": [], "disabled": [{"name": "TLSAdherence"}]},
        {"version": "4.21.9", "enabled": [{"name": "TLSAdherence"}], "disabled": []}]
    assert by(evaluate(raw, catalog, platform), "PQC-CFG-02")[0]["status"] == "NOT_APPLICABLE"


def test_feature_gates_without_a_block_for_this_version_are_an_error(catalog, platform):
    raw = make_raw(version="4.22.25", adherence="StrictAllComponents")
    raw["featuregate"]["resources"][0]["status"]["featureGates"] = [
        {"version": "4.21.9", "enabled": [{"name": "TLSAdherence"}], "disabled": []}]
    assert by(evaluate(raw, catalog, platform), "PQC-CFG-02")[0]["status"] == "ERROR"


def test_non_forward_secret_and_anonymous_suites_are_flagged(catalog, platform):
    assert pqc.classify_cipher("TLS_DH_anon_WITH_AES_128_GCM_SHA256") == ["ANONYMOUS_KEX"]
    assert pqc.classify_cipher("ADH-AES128-GCM-SHA256") == ["ANONYMOUS_KEX"]
    for name in ("TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", "TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
                 "TLS_PSK_WITH_AES_128_GCM_SHA256", "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256"):
        assert pqc.classify_cipher(name) == ["STATIC_KEX"], name
    for name in ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
                 "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"):
        assert pqc.classify_cipher(name) == [], name
    assert pqc.classify_cipher("TLS_RSA_WITH_AES_128_GCM_SHA256") == ["STATIC_RSA_KEX"]
    raw = make_raw()
    raw["op_kubeapiserver"]["resources"][0]["spec"]["observedConfig"]["servingInfo"]["cipherSuites"] = [
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DH_anon_WITH_AES_128_GCM_SHA256"]
    assert by(evaluate(raw, catalog, platform), "PQC-TLS-05", "kube-apiserver")[0]["status"] == "FAIL"


def test_every_weakness_named_by_the_classifier_is_documented():
    import yaml as _yaml
    from conftest import FILES
    vulns = _yaml.safe_load(open(FILES / "vulnerabilities.yml"))["vulnerabilities"]
    for v in ("ANONYMOUS_KEX", "STATIC_KEX", "STATIC_RSA_KEX", "SWEET32", "CBC_PADDING_ORACLE", "SHA1_MAC"):
        assert v in vulns, v


def test_pss_with_sha1_is_weak(catalog, platform):
    pem = CERTS["rsa2048_pss_sha1"]  # openssl req -x509 -newkey rsa:2048 -sha1 -sigopt rsa_padding_mode:pss
    assert pqc.parse_cert_bundle(pem, "ns/x")["certs"][0]["signature_hash"] == "sha1"
    assert by(evaluate(make_raw(bundles={"ns/x": pem}), catalog, platform), "PQC-PKI-02", "ns/x")[0]["status"] == "FAIL"


def test_cluster_update_in_progress_blocks_passes(catalog, platform):
    raw = make_raw(**MODERN_ALL)
    raw["clusterversion"]["resources"][0]["status"] = {
        "desired": {"version": "4.23.0"},
        "history": [{"state": "Partial", "version": "4.23.0"}, {"state": "Completed", "version": "4.22.25"}]}
    f = evaluate(raw, catalog, platform)
    assert facts_for(raw)["cluster"]["updating_to"] == "4.23.0"
    for cid in ("PQC-TLS-01", "PQC-KEX-01"):
        r = by(f, cid, "kube-apiserver")[0]
        assert r["status"] == "MANUAL" and "4.23.0" in r["note"], cid


@pytest.mark.parametrize("msg, expect", [
    ('Failed to create object: {"kind":"Status","message":"Unauthorized","reason":"Unauthorized","code":401}',
     "not logged in to the cluster, or the login has expired (401 Unauthorized)"),
    ("Exception '401\nReason: Unauthorized\nHTTP response headers: HTTPHeaderDict({'Audit-Id': 'x'})", "401 Unauthorized"),
    ("Could not create API client: Invalid kube-config file. No configuration found.", "No cluster login was found"),
    ("HTTPSConnectionPool(host='api.example.com', port=6443): Max retries exceeded", "did not answer"),
    ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate", "could not be verified"),
    ('Failed to create object: {"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"selfsubjectreviews.authentication.k8s.io is forbidden: User \\"system:anonymous\\" cannot create resource \\"selfsubjectreviews\\" in API group \\"authentication.k8s.io\\" at the cluster scope","reason":"Forbidden","code":403}',
     "not logged in to the cluster: the login holds no token"),
    ('Failed to create object: {"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"the server is currently unable to handle the request","reason":"ServiceUnavailable","code":503}',
     "cannot be used: the server is currently unable to handle the request."),
    ("something new happened.", "cannot be used: something new happened."),
    (None, "cannot be used: no response."),
])
def test_login_problem_is_one_sentence_without_a_traceback(msg, expect):
    from ansible_collections.v1k0d3n.ocp_pqc.plugins.filter.pqc import pqc_login_problem
    text = pqc_login_problem({"msg": msg} if msg else None)
    assert expect in text and "\n" not in text and "HTTPHeaderDict" not in text and '"kind"' not in text and len(text) < 360


# What kubernetes.core prints when the module itself crashes on an API
# answer. Seen in AAP 2.7 (kubernetes client 29) with a rejected token: the
# registered result says only "MODULE FAILURE" and the cause is in stderr.
CRASH_401 = """Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/kubernetes/dynamic/client.py", line 270, in request
    api_response = self.client.call_api(
  File "/usr/local/lib/python3.12/site-packages/kubernetes/client/api_client.py", line 401, in call_api
    return self.__call_api(resource_path, method,
  File "/usr/local/lib/python3.12/site-packages/kubernetes/client/rest.py", line 238, in request
    raise ApiException(http_resp=r)
kubernetes.client.exceptions.ApiException: (401)
Reason: Unauthorized
HTTP response headers: HTTPHeaderDict({'Audit-Id': 'x', 'Content-Type': 'application/json'})
HTTP response body: b'{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Unauthorized","reason":"Unauthorized","code":401}\\n'
"""
CRASH_OTHER = """Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/kubernetes/client/api_client.py", line 401, in call_api
    return self.__call_api(resource_path, method,
ValueError: something broke in the client
"""


@pytest.mark.parametrize("result, expect, absent", [
    ({"msg": "MODULE FAILURE\nSee stdout/stderr for the exact error", "module_stderr": CRASH_401, "rc": 1},
     "You are not logged in to the cluster, or the login has expired (401 Unauthorized).", "MODULE FAILURE"),
    ({"msg": "MODULE FAILURE\nSee stdout/stderr for the exact error", "exception": CRASH_401.replace("(401)", "(403)").replace("Unauthorized", "Forbidden")},
     "The cluster API cannot be used: 403 Reason: Forbidden.", "MODULE FAILURE"),
    # A line number 401 in a traceback is not a 401 from the API.
    ({"msg": "MODULE FAILURE\nSee stdout/stderr for the exact error", "module_stderr": CRASH_OTHER},
     "The cluster API cannot be used: ValueError: something broke in the client.", "401 Unauthorized"),
    ({"msg": "MODULE FAILURE\nSee stdout/stderr for the exact error"},
     "The cluster API cannot be used: the module failed and printed nothing.", "MODULE FAILURE"),
])
def test_a_crashed_module_is_explained_by_its_cause_not_by_module_failure(result, expect, absent):
    from ansible_collections.v1k0d3n.ocp_pqc.plugins.filter.pqc import pqc_login_problem
    text = pqc_login_problem(result)
    assert text == expect
    assert absent not in text and "Traceback" not in text and "HTTPHeaderDict" not in text and "\n" not in text
