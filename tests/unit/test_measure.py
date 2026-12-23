"""Opt-in measurement: what is targeted, and how results change findings, the CBOM and profiles."""
import copy
import json

from conftest import by, facts_for, make_raw, pqc, statuses

from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils import cbom, measure, profiles

NOW = "2026-12-21T00:00:00Z"


def node(name, pool, roles=("worker",), ready=True, address="192.0.2.10"):
    return {"metadata": {"name": name, "labels": {"node-role.kubernetes.io/%s" % r: "" for r in roles},
                         "annotations": {measure.CURRENT_CONFIG: "rendered-%s-1" % pool}},
            "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
                       "addresses": [{"type": "InternalIP", "address": address}, {"type": "Hostname", "address": name}]}}


INGRESS_CONFIG = {"status": {"componentRoutes": [
    {"name": "oauth-openshift", "namespace": "openshift-authentication",
     "currentHostnames": ["oauth-openshift.apps.example.com"]}]}}


def plan_for(facts, nodes, ingress=INGRESS_CONFIG, platform=None, **kw):
    return measure.build_targets(nodes, ingress, facts, pqc.surfaces(facts, platform), **kw)


def ha_facts():
    raw = make_raw()
    raw["ingresscontrollers"]["resources"][0]["status"]["domain"] = "apps.example.com"
    return facts_for(raw)


NODES = [node("cp-b", "master", ("master",), address="192.0.2.12"), node("cp-a", "master", ("master",)),
         node("w-1", "worker", address="192.0.2.20")]


# --------------------------------------------------------------------------
# Targets
# --------------------------------------------------------------------------

def test_targets_one_ready_node_per_pool_and_the_control_plane(platform):
    p = plan_for(ha_facts(), NODES, platform=platform)
    t = {x["id"]: x for x in p["targets"]}
    assert t["ssh:master"]["host"] == "192.0.2.10" and p["labels"]["ssh:master"] == "node cp-a port 22"
    assert t["ssh:worker"]["host"] == "192.0.2.20"
    assert t["tls:kubelet/worker"]["port"] == 10250
    assert {t["tls:%s" % s]["port"] for s in ("kube-apiserver", "etcd", "kube-controller-manager",
                                                "kube-scheduler")} == {6443, 2379, 10257, 10259}
    assert t["tls:ingress/default"]["sni"] == "ocp-pqc-measure-no-route.apps.example.com"
    assert t["tls:oauth-server"]["host"] == "oauth-openshift.apps.example.com"
    assert set(p["skipped"]["tls"]) == {"openshift-apiserver", "oauth-apiserver"}  # pod network


def test_not_ready_nodes_are_not_used(platform):
    nodes = [node("cp-a", "master", ("master",), ready=False), node("cp-b", "master", ("master",), address="192.0.2.12"),
             node("w-1", "worker", ready=False)]
    p = plan_for(ha_facts(), nodes, platform=platform)
    t = {x["id"]: x for x in p["targets"]}
    assert t["ssh:master"]["host"] == "192.0.2.12"
    assert "ssh:worker" not in t and "no Ready node" in p["failed"]["ssh"]["worker"]


def test_pool_without_machines_is_not_applicable(platform):
    facts = ha_facts()
    facts["pools"][1]["machine_count"] = 0
    p = plan_for(facts, NODES[:2], platform=platform)
    assert p["skipped"]["ssh"]["worker"] == "pool has no machines"


def test_unreadable_nodes_fail_the_node_targets(platform):
    p = plan_for(ha_facts(), None, platform=platform)
    assert not [t for t in p["targets"] if t["id"].startswith("ssh:")]
    assert p["failed"]["ssh"] == {"master": "node list unreadable", "worker": "node list unreadable"}
    assert p["failed"]["tls"]["kube-apiserver"] == "node list unreadable"


def test_oauth_without_reported_host_is_not_guessed(platform):
    p = plan_for(ha_facts(), NODES, ingress=None, platform=platform)
    assert "tls:oauth-server" not in {t["id"] for t in p["targets"]}
    assert "componentRoutes" in p["failed"]["tls"]["oauth-server"]


def test_address_override(platform):
    p = plan_for(ha_facts(), NODES, platform=platform, overrides={"w-1": "198.51.100.7"})
    assert {x["id"]: x for x in p["targets"]}["ssh:worker"]["host"] == "198.51.100.7"


def test_only_ssh_or_only_tls(platform):
    assert {t["kind"] for t in plan_for(ha_facts(), NODES, platform=platform, tls=False)["targets"]} == {"ssh"}
    assert {t["kind"] for t in plan_for(ha_facts(), NODES, platform=platform, ssh=False)["targets"]} == {"tls"}


def test_merge_keeps_no_addresses(platform):
    facts = ha_facts()
    p = plan_for(facts, NODES, platform=platform)
    results = {t["id"]: ({"kex": ["curve25519-sha256"], "host_key_algorithms": ["ssh-ed25519"]} if t["kind"] == "ssh"
                         else {"versions": {"TLSv1.3": True}, "error": None}) for t in p["targets"]}
    merged = measure.merge(facts, p, results, NOW)
    text = json.dumps(merged["measurements"])
    assert "192.0.2" not in text and "example.com" not in text
    assert merged["measurements"]["ssh"]["master"]["node"] == "cp-a"
    assert merged["measurements"]["tls"]["openshift-apiserver"] == {"skipped": p["skipped"]["tls"]["openshift-apiserver"]}


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

def tls_m(versions=("TLSv1.3",), g13=(), g12=(), chosen=None, error=None, inconclusive=None):
    """Shaped like probe_tls output: every probed group is True or False."""
    from ansible_collections.v1k0d3n.ocp_pqc.plugins.module_utils.pqc_probe import GROUPS, GROUPS_TLS12
    return {"target": "node n1 port 1", "measured_at": NOW, "error": error,
            "versions": {v: v in versions for v in ("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0")},
            "groups_tls13": {g: g in g13 for g in GROUPS} if "TLSv1.3" in versions else {},
            "groups_tls12": {g: g in g12 for g in GROUPS_TLS12} if "TLSv1.2" in versions else {},
            "chosen_tls13": chosen, "inconclusive": inconclusive or {}}


def measured(raw, tls=None, ssh=None):
    facts = facts_for(raw)
    facts["measurements"] = {"measured_at": NOW, "tls": tls or {}, "ssh": ssh or {}}
    return facts


def run(facts, catalog, platform):
    return pqc.evaluate(facts, catalog, platform, now=NOW)


def test_measured_old_version_fails_even_when_configuration_passes(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    f = run(measured(raw, tls={"kube-apiserver": tls_m(("TLSv1.3", "TLSv1.2"), g13=["X25519MLKEM768"])}),
            catalog, platform)
    r = by(f, "PQC-TLS-01", "kube-apiserver")[0]
    assert r["status"] == "FAIL" and r["observed"] == "measured: accepts TLS 1.2"
    assert "configuration reads TLS 1.3" in r["note"]
    assert by(f, "PQC-KEX-01", "kube-apiserver")[0]["status"] == "FAIL"
    assert by(f, "PQC-TLS-01", "etcd")[0]["status"] == "PASS"  # not measured: unchanged


def test_measurement_confirms_a_pass(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    f = run(measured(raw, tls={"etcd": tls_m(g13=["X25519MLKEM768", "X25519"], chosen="X25519MLKEM768")}),
            catalog, platform)
    r = by(f, "PQC-TLS-01", "etcd")[0]
    assert r["status"] == "PASS" and "Confirmed by handshake" in r["note"]
    assert r["evidence"]["measured"]["accepted_versions"] == ["TLSv1.3"]
    k = by(f, "PQC-KEX-01", "etcd")[0]
    assert k["status"] == "PASS" and "accepts X25519MLKEM768" in k["observed"]
    assert "X25519" in k["note"]  # classical still accepted is said out loud


def test_measurement_never_turns_a_fail_into_a_pass(catalog, platform):
    raw = make_raw(cp_min="VersionTLS12")  # configuration allows TLS 1.2
    f = run(measured(raw, tls={"etcd": tls_m(g13=["X25519MLKEM768"])}), catalog, platform)
    r = by(f, "PQC-TLS-01", "etcd")[0]
    assert r["status"] == "FAIL" and "refused every version below TLS 1.3" in r["note"]
    assert by(f, "PQC-KEX-01", "etcd")[0]["status"] == "FAIL"


def test_measured_old_version_fails_an_unreadable_surface(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    raw["op_etcd"] = {"failed": True, "msg": "forbidden", "resources": []}
    f = run(measured(raw, tls={"etcd": tls_m(("TLSv1.3", "TLSv1.1"))}), catalog, platform)
    assert by(f, "PQC-TLS-04", "etcd")[0]["status"] == "FAIL"  # ERROR -> FAIL: evidence of TLS 1.1
    assert by(f, "PQC-KEX-01", "etcd")[0]["status"] == "ERROR"  # never ERROR -> PASS


def test_failed_measurement_changes_nothing(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    base = run(facts_for(raw), catalog, platform)
    f = run(measured(raw, tls={"etcd": {"error": "cannot connect: timed out", "target": "x", "measured_at": NOW}}),
            catalog, platform)
    for cid in ("PQC-TLS-01", "PQC-KEX-01"):
        assert by(f, cid, "etcd")[0]["status"] == by(base, cid, "etcd")[0]["status"]
        assert "measurement failed" in by(f, cid, "etcd")[0]["note"]


def test_missing_mlkem_probe_is_inconclusive(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    m = tls_m(g13=["X25519"])
    del m["groups_tls13"]["X25519MLKEM768"]
    assert by(run(measured(raw, tls={"etcd": m}), catalog, platform), "PQC-KEX-01", "etcd")[0]["status"] == "MANUAL"


def test_no_mlkem_accepted_fails(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    f = run(measured(raw, tls={"etcd": tls_m(g13=["X25519", "secp256r1"])}), catalog, platform)
    r = by(f, "PQC-KEX-01", "etcd")[0]
    assert r["status"] == "FAIL" and "no ML-KEM group accepted" in r["observed"]


def test_inconclusive_mlkem_probes_stay_manual(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    m = tls_m(g13=["X25519"])
    m["groups_tls13"]["X25519MLKEM768"] = None
    m["inconclusive"] = {"TLSv1.3 X25519MLKEM768": "alert decode_error"}
    r = by(run(measured(raw, tls={"etcd": m}), catalog, platform), "PQC-KEX-01", "etcd")[0]
    assert r["status"] == "MANUAL" and "decode_error" in r["note"]


def test_pure_mlkem_only_is_manual(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    m = tls_m(g13=["MLKEM1024"])
    r = by(run(measured(raw, tls={"etcd": m}), catalog, platform), "PQC-KEX-01", "etcd")[0]
    assert r["status"] == "MANUAL" and "not hybrid" in r["note"]


def test_measured_pass_under_fips(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13", fips=True)
    f = run(measured(raw, tls={"etcd": tls_m(g13=["X25519MLKEM768"])}), catalog, platform)
    r = by(f, "PQC-KEX-01", "etcd")[0]
    assert r["status"] == "PASS" and "FIPS mode is on" in r["note"]
    assert by(f, "PQC-KEX-01", "kube-apiserver")[0]["status"] == "MANUAL"  # not measured: FIPS caveat stays


def test_unmeasurable_surface_says_why(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    f = run(measured(raw, tls={"openshift-apiserver": {"skipped": "runs on the pod network"}}), catalog, platform)
    r = by(f, "PQC-KEX-01", "openshift-apiserver")[0]
    assert r["status"] == "MANUAL" and r["note"].startswith("Not measured: runs on the pod network")


def test_cnsa_measured_extra_groups_fail(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13", gates_enabled=["TLSGroupPreferences"],
                   api_profile={"type": "Custom", "custom": {"minTLSVersion": "VersionTLS13",
                                                             "ciphers": ["TLS_AES_256_GCM_SHA384"],
                                                             "groups": ["SecP384r1MLKEM1024"]}})
    facts = measured(raw, tls={"etcd": tls_m(g13=["SecP384r1MLKEM1024", "X25519"])})
    f = pqc.evaluate(facts, catalog, platform, settings={"frameworks": ["cnsa_2_0"]}, now=NOW)
    rows = {r["subject"]: r for r in by(f, "PQC-KEX-02")}
    assert rows["etcd"]["status"] == "FAIL" and "measured: accepts X25519" in rows["etcd"]["observed"]
    assert rows["kube-apiserver"]["status"] == "MANUAL"


def test_ssh_pool_without_machines_is_not_applicable(catalog, platform):
    facts = measured(make_raw(), ssh={"worker": {"skipped": "pool has no machines"},
                                      "master": {"error": "not measured: no Ready node", "measured_at": NOW}})
    f = run(facts, catalog, platform)
    assert statuses(f, "PQC-SSH-01") == {"sshd/master": "MANUAL", "sshd/worker": "NOT_APPLICABLE"}
    assert by(f, "PQC-SSH-02", "sshd/worker/host keys")[0]["status"] == "NOT_APPLICABLE"
    assert by(f, "PQC-SSH-02", "sshd/master/host keys")[0]["status"] == "MANUAL"


def test_real_rhcos_offer_fails_ssh_kex(catalog, platform):
    # What OpenSSH 9.9 on RHCOS 4.22 offered when measured (default crypto-policy).
    kex = ["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
           "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha256",
           "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "ext-info-s",
           "kex-strict-s-v00@openssh.com"]
    facts = measured(make_raw(), ssh={"master": {"node": "n1", "kex": kex,
                                                 "host_key_algorithms": ["rsa-sha2-512", "ecdsa-sha2-nistp256",
                                                                         "ssh-ed25519"]}})
    f = run(facts, catalog, platform)
    assert by(f, "PQC-SSH-01", "sshd/master")[0]["status"] == "FAIL"
    assert by(f, "PQC-SSH-02", "sshd/master/host keys")[0]["status"] == "PASS"
    assert by(f, "PQC-SSH-03", "sshd/master/host keys")[0]["status"] == "FAIL"


# --------------------------------------------------------------------------
# CBOM and profiles
# --------------------------------------------------------------------------

def bom_for(facts, platform):
    return cbom.build_cbom(facts, platform, "0", pqc.surfaces(facts, platform))


def test_cbom_lists_measured_groups_per_version(platform):
    facts = measured(make_raw(cp_min="VersionTLS13"), tls={
        "etcd": tls_m(g13=["X25519MLKEM768", "SecP384r1MLKEM1024", "X25519", "ffdhe3072", "brainpoolP256r1tls13"])})
    bom = bom_for(facts, platform)
    assert cbom.check_refs(bom) == []
    svc = next(s for s in bom["services"] if s["name"] == "etcd")
    props = {p["name"]: p["value"] for p in svc["properties"]}
    assert "ocp-pqc:measured" in props and "ocp-pqc:mlkem-reference-test" not in props
    uses = [u for u in profiles.extract_uses(bom) if u["subject"] == "etcd" and u["kind"] == "key-exchange"]
    names = {u["name"] for u in uses}
    assert {"X25519MLKEM768", "SecP384r1MLKEM1024", "X25519", "ffdhe3072", "brainpoolP256r1tls13"} <= names
    assert not [u for u in uses if u.get("unknown")]  # the "not in the evidence" use is gone


def test_cbom_with_measurement_is_schema_valid(platform):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    facts = measured(make_raw(cp_min="VersionTLS13"), tls={
        "etcd": tls_m(g13=["X25519MLKEM768", "MLKEM1024", "ffdhe4096", "brainpoolP512r1tls13"]),
        "ingress/default": tls_m(("TLSv1.3", "TLSv1.2"), g13=["X25519"], g12=["secp256r1"]),
        "kube-apiserver": {"error": "cannot connect: timed out", "target": "x", "measured_at": NOW},
        "openshift-apiserver": {"skipped": "pod network"}})
    bom = bom_for(facts, platform)
    errors = JsonStrictValidator(SchemaVersion.V1_7).validate_str(json.dumps(bom))
    assert errors is None, errors
    ing = next(s for s in bom["services"] if s["name"] == "ingress/default")
    versions = sorted(bom_ref.split(":")[2] for d in bom["dependencies"] if d["ref"] == ing["bom-ref"]
                      for bom_ref in d.get("dependsOn", []))
    assert versions == ["tls-1.2", "tls-1.3"]  # measured TLS 1.2 is listed even though the config says 1.3
    api = next(s for s in bom["services"] if s["name"] == "kube-apiserver")
    assert "ocp-pqc:measurement-failed" in {p["name"] for p in api["properties"]}


def test_profiles_judge_measured_groups(platform):
    facts = measured(make_raw(cp_min="VersionTLS13"), tls={"etcd": tls_m(g13=["X25519MLKEM768", "X25519"])})
    bom = bom_for(facts, platform)
    defs = [__import__("yaml").safe_load(open(f)) for f in sorted(
        __import__("glob").glob(str(__import__("conftest").FILES / "profiles" / "*.yml")))]
    res = profiles.evaluate_profiles(bom, defs, ["nist-ir-8547"], "2026-12-22")[0]
    etcd = {r["name"]: r["verdict"] for r in res["results"] if r["subject"] == "etcd" and r["kind"] == "key-exchange"}
    assert etcd == {"X25519MLKEM768": "allowed", "X25519": "allowed"}
    later = profiles.evaluate_profiles(bom, defs, ["nist-ir-8547"], "2036-01-01")[0]
    etcd = {r["name"]: r["verdict"] for r in later["results"] if r["subject"] == "etcd" and r["kind"] == "key-exchange"}
    assert etcd == {"X25519MLKEM768": "allowed", "X25519": "disallowed"}


def test_no_measurement_no_change(catalog, platform):
    raw = make_raw(cp_min="VersionTLS13")
    a = run(facts_for(raw), catalog, platform)
    facts = facts_for(raw)
    facts["measurements"] = {"measured_at": NOW, "tls": {}, "ssh": {}}
    assert run(facts, catalog, platform) == a
    assert copy.deepcopy(a) == a


def test_result_lines():
    lines = measure.result_lines({"tls": {"etcd": tls_m(g13=["X25519MLKEM768"]), "x": {"skipped": "pod network"},
                                          "y": {"error": "timed out"}},
                                  "ssh": {"master": {"kex": ["curve25519-sha256", "ext-info-s"]}}})
    assert lines == ["etcd: TLSv1.3; TLS 1.3 groups X25519MLKEM768", "x: not measured (pod network)",
                     "y: NOT MEASURED (timed out)", "sshd/master: key exchange curve25519-sha256"]


def test_failed_measurement_never_leaves_a_pass(catalog, platform):
    """Outside review finding 1: a timed-out measurement is not evidence."""
    raw = make_raw(cp_min="VersionTLS13")
    f = run(measured(raw, tls={"etcd": {"error": "cannot connect: timed out", "target": "x", "measured_at": NOW}}),
            catalog, platform)
    r = by(f, "PQC-KEX-01", "etcd")[0]
    assert r["status"] == "MANUAL" and "measurement failed" in r["note"]


def test_failed_measurement_turns_a_pass_into_manual():
    res = {"surface": "etcd", "status": "PASS", "evidence": {}, "note": None}
    out = pqc._mlkem_measured(res, {"error": "timed out", "target": "x", "measured_at": NOW}, "off")
    assert out["status"] == "MANUAL"


def test_hybrid_accepted_but_older_refusal_unconfirmed_is_manual(catalog, platform):
    """Outside review finding 1: hybrid accepted, TLS 1.2 refusal inconclusive."""
    raw = make_raw(cp_min="VersionTLS13")
    m = tls_m(g13=["X25519MLKEM768", "X25519"])
    m["versions"]["TLSv1.2"] = None
    m["inconclusive"] = {"TLSv1.2": "connection reset"}
    r = by(run(measured(raw, tls={"etcd": m}), catalog, platform), "PQC-KEX-01", "etcd")[0]
    assert r["status"] == "MANUAL"
    assert "refusal of TLS 1.2 not confirmed" in r["observed"] and "connection reset" in r["note"]
