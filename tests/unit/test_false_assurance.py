"""Regression tests: the audit must never report PASS without evidence.

Each test reproduces a false-assurance path found in an independent review
(December 2026) and asserts the corrected behaviour.
"""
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
    f = evaluate(make_raw(version="5.0.1", **MODERN_ALL), catalog, platform)
    assert set(statuses(f, "PQC-KEX-01").values()) == {"MANUAL"}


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
