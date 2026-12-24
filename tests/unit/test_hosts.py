"""SSH, OVN IPsec, trust bundles and image-signing checks (read-only evidence)."""
import base64
import json

from conftest import (CERTS, KEYS, SSH_KEY_COMMENT, by, data_url, evaluate, facts_for, forbidden, make_raw,
                      ok, pqc, statuses)


# --- SSH key parsing -------------------------------------------------------

def test_ssh_key_parse_drops_comment_and_options():
    line = 'from="192.0.2.0/24",no-pty ' + KEYS["ssh_ed25519"] + " " + SSH_KEY_COMMENT
    key = pqc.parse_ssh_pubkey(line)
    assert key["type"] == "ssh-ed25519" and key["bits"] == 256 and key["error"] is None
    assert key["fingerprint"].startswith("SHA256:")
    assert SSH_KEY_COMMENT not in json.dumps(key) and "192.0.2.0" not in json.dumps(key)


def test_ssh_rsa_size_read_from_the_key_data():
    assert pqc.parse_ssh_pubkey(KEYS["ssh_rsa1024"])["bits"] == 1024


def test_ssh_key_type_must_match_key_data():
    blob = KEYS["ssh_ed25519"].split()[1]
    assert pqc.parse_ssh_pubkey("ssh-rsa " + blob)["error"]


def test_ssh_garbage_is_an_error_not_a_pass():
    assert pqc.parse_ssh_pubkey("ssh-rsa !!!notbase64")["error"]
    assert pqc.parse_ssh_pubkey("hello world")["error"]


def test_comment_never_reaches_facts(catalog, platform):
    facts = facts_for(make_raw())
    assert SSH_KEY_COMMENT not in json.dumps(facts)


# --- SSH controls ----------------------------------------------------------

def test_ssh_kex_is_manual_without_measurement(catalog, platform):
    f = evaluate(make_raw(), catalog, platform)
    assert set(statuses(f, "PQC-SSH-01").values()) == {"MANUAL"}
    assert "audit-measure" in by(f, "PQC-SSH-01")[0]["note"]


def _measured(raw, ssh):
    facts = facts_for(raw)
    facts["measurements"] = {"ssh": ssh}
    return facts


def test_ssh_kex_measured(catalog, platform):
    facts = _measured(make_raw(), {
        "master": {"node": "n1", "kex": ["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"],
                   "host_key_algorithms": ["rsa-sha2-512", "ssh-ed25519"]},
        "worker": {"node": "n2", "kex": ["sntrup761x25519-sha512", "curve25519-sha256"],
                   "host_key_algorithms": ["ssh-dss"]}})
    f = pqc.evaluate(facts, catalog, platform, now="2026-12-21T00:00:00Z")
    kex = statuses(f, "PQC-SSH-01")
    assert kex == {"sshd/master": "PASS", "sshd/worker": "FAIL"}
    assert "curve25519-sha256" in by(f, "PQC-SSH-01", "sshd/master")[0]["note"]  # classical still offered
    assert "not a NIST-standardized" in by(f, "PQC-SSH-01", "sshd/worker")[0]["note"]
    strength = statuses(f, "PQC-SSH-02")
    assert strength["sshd/master/host keys"] == "PASS" and strength["sshd/worker/host keys"] == "FAIL"
    assert statuses(f, "PQC-SSH-03")["sshd/master/host keys"] == "FAIL"


def test_ssh_failed_measurement_is_manual_never_pass(catalog, platform):
    facts = _measured(make_raw(), {"master": {"node": "n1", "error": "connection refused"}})
    f = pqc.evaluate(facts, catalog, platform, now="2026-12-21T00:00:00Z")
    assert by(f, "PQC-SSH-01", "sshd/master")[0]["status"] == "MANUAL"
    assert by(f, "PQC-SSH-02", "sshd/master/host keys")[0]["status"] == "MANUAL"


def test_weak_authorized_key_fails(catalog, platform):
    f = evaluate(make_raw(ssh_keys=[KEYS["ssh_rsa1024"]]), catalog, platform)
    rows = [x for x in by(f, "PQC-SSH-02") if " key " in x["subject"]]
    assert {x["status"] for x in rows} == {"FAIL"} and "1024" in rows[0]["observed"]


def test_good_authorized_key_passes_strength_fails_pq(catalog, platform):
    f = evaluate(make_raw(), catalog, platform)
    rows = [x for x in by(f, "PQC-SSH-02") if " key " in x["subject"]]
    assert {x["status"] for x in rows} == {"PASS"}
    pq = [x for x in by(f, "PQC-SSH-03") if " key " in x["subject"]]
    assert {x["status"] for x in pq} == {"FAIL"}


def test_unreadable_pools_make_ssh_errors(catalog, platform):
    raw = make_raw()
    raw["machineconfigpools"] = forbidden()
    f = evaluate(raw, catalog, platform)
    for cid in ("PQC-SSH-01", "PQC-SSH-02", "PQC-SSH-03"):
        assert set(statuses(f, cid).values()) == {"ERROR"}


def test_crypto_policy_from_rendered_config_is_reported(catalog, platform):
    from conftest import rendered_mc
    raw = make_raw(pools=("master",))
    raw["rendered_mc:rendered-master-1"] = ok(rendered_mc("rendered-master-1", crypto_policy="DEFAULT:PQ"))
    f = evaluate(raw, catalog, platform)
    assert "DEFAULT:PQ" in by(f, "PQC-SSH-01", "sshd/master")[0]["observed"]


# --- IPsec -----------------------------------------------------------------

def test_ipsec_modes(catalog, platform):
    assert statuses(evaluate(make_raw(), catalog, platform), "PQC-NET-01") == {"network/cluster": "FAIL"}
    assert statuses(evaluate(make_raw(ipsec="External"), catalog, platform), "PQC-NET-01") == {"network/cluster": "FAIL"}
    assert statuses(evaluate(make_raw(ipsec="Full"), catalog, platform), "PQC-NET-01") == {"network/cluster": "MANUAL"}


def test_ipsec_legacy_empty_config_means_full(catalog, platform):
    raw = make_raw()
    raw["network"] = ok({"spec": {"defaultNetwork": {"type": "OVNKubernetes", "ovnKubernetesConfig": {"ipsecConfig": {}}}}})
    assert statuses(evaluate(raw, catalog, platform), "PQC-NET-01") == {"network/cluster": "MANUAL"}


def test_ipsec_single_node_not_applicable(catalog, platform):
    f = evaluate(make_raw(topology="SingleReplica", pools=("master",)), catalog, platform)
    assert statuses(f, "PQC-NET-01") == {"network/cluster": "NOT_APPLICABLE"}


def test_ipsec_unreadable_is_error(catalog, platform):
    raw = make_raw()
    raw["network"] = forbidden()
    assert statuses(evaluate(raw, catalog, platform), "PQC-NET-01") == {"network/cluster": "ERROR"}


# --- Image signing ---------------------------------------------------------

def test_classical_release_key_fails(catalog, platform):
    f = evaluate(make_raw(), catalog, platform)
    row = by(f, "PQC-SIG-01", "openshift/keyData")[0]
    assert row["status"] == "FAIL" and row["observed"] == "RSA-4096"


def test_no_policies_is_not_applicable(catalog, platform):
    f = evaluate(make_raw(image_policies=[]), catalog, platform)
    assert statuses(f, "PQC-SIG-01") == {"image-policies": "NOT_APPLICABLE"}


def test_policy_api_missing_on_older_release_is_not_an_error(catalog, platform):
    raw = make_raw()
    raw["clusterimagepolicies"] = {"api_found": False, "resources": [], "failed": False}
    raw["imagepolicies"] = {"api_found": False, "resources": [], "failed": False}
    f = evaluate(raw, catalog, platform)
    assert statuses(f, "PQC-SIG-01") == {"image-policies": "NOT_APPLICABLE"}


def test_unreadable_policies_are_error(catalog, platform):
    raw = make_raw()
    raw["clusterimagepolicies"] = forbidden()
    assert "ERROR" in statuses(evaluate(raw, catalog, platform), "PQC-SIG-01").values()


def test_bad_key_data_is_error(catalog, platform):
    pol = {"metadata": {"name": "bad"}, "spec": {"policy": {"rootOfTrust": {
        "policyType": "PublicKey", "publicKey": {"keyData": base64.b64encode(b"not a key").decode()}}}}}
    f = evaluate(make_raw(image_policies=[pol]), catalog, platform)
    assert by(f, "PQC-SIG-01", "bad/keyData")[0]["status"] == "ERROR"


def test_pki_policy_cas_are_classified(catalog, platform):
    pol = {"metadata": {"name": "pki"}, "spec": {"policy": {"rootOfTrust": {
        "policyType": "PKI", "pki": {"caRootsData": base64.b64encode(CERTS["rsa2048"].encode()).decode()}}}}}
    f = evaluate(make_raw(image_policies=[pol]), catalog, platform)
    assert {x["status"] for x in by(f, "PQC-SIG-01")} == {"FAIL"}


def test_ml_dsa_spki_recognized_without_library_support():
    # SubjectPublicKeyInfo with the ML-DSA-65 OID and a dummy key: the OID
    # fallback must still classify it as post-quantum.
    oid = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])
    alg = bytes([0x30, len(oid)]) + oid
    bits = bytes([0x03, 0x05, 0x00, 1, 2, 3, 4])
    spki = bytes([0x30, len(alg) + len(bits)]) + alg + bits
    pem = "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % base64.b64encode(spki).decode()
    key = pqc.parse_public_key_pem(pem)
    assert key["key_type"] == "ML-DSA-65" and key["post_quantum"] is True


# --- Trust bundles from cluster configuration ------------------------------

def test_registry_ca_configmap_every_key_assessed(catalog, platform):
    raw = make_raw()
    raw["cm:openshift-config/registry-cas"] = ok({"data": {"registry.example.com..5000": CERTS["rsa2048"],
                                                          "other.example.com": CERTS["ecp256"]}})
    bundles = [{"source": k[3:], "key": "ca-bundle.crt"} for k in raw if k.startswith("cm:") and "registry" not in k]
    bundles.append({"source": "openshift-config/registry-cas", "key": "*"})
    facts = pqc.build_facts(raw, bundles=bundles, collected_at="2026-12-21T00:00:00Z")
    names = [b["source"] for b in facts["certificates"]]
    assert "openshift-config/registry-cas/registry.example.com..5000" in names
    assert "openshift-config/registry-cas/other.example.com" in names
    f = pqc.evaluate(facts, catalog, platform, now="2026-12-21T00:00:00Z")
    assert any(x["subject"].startswith("openshift-config/registry-cas/") for x in by(f, "PQC-PKI-01"))


def test_unreadable_configured_bundle_is_error(catalog, platform):
    raw = make_raw()
    raw["cm:openshift-config/user-ca-bundle"] = forbidden()
    bundles = [{"source": k[3:], "key": "ca-bundle.crt"} for k in raw if k.startswith("cm:")]
    facts = pqc.build_facts(raw, bundles=bundles, collected_at="2026-12-21T00:00:00Z")
    f = pqc.evaluate(facts, catalog, platform, now="2026-12-21T00:00:00Z")
    assert "ERROR" in {x["status"] for x in by(f, "PQC-PKI-01") if "user-ca-bundle" in x["subject"]}


def test_data_url_helper_is_used(catalog):  # keeps the import honest for linters
    assert data_url("x").startswith("data:")


# --- break-glass readiness (PQC-OPS-03) --------------------------------------

def test_break_glass_passes_when_the_control_plane_pool_accepts_a_key(catalog, platform):
    r = by(evaluate(make_raw(), catalog, platform), "PQC-OPS-03")
    assert [(x["subject"], x["status"], x["observed"]) for x in r] == [("sshd/master/break-glass", "PASS", "1 authorized")]
    assert "not a login" in r[0]["note"] and "just ssh-verify" in r[0]["note"]


def test_break_glass_fails_when_the_control_plane_pool_accepts_no_key(catalog, platform):
    r = by(evaluate(make_raw(ssh_keys=[]), catalog, platform), "PQC-OPS-03")[0]
    assert (r["status"], r["observed"]) == ("FAIL", "none authorized")
    assert "SSH break-glass is not possible" in r["note"]


def test_break_glass_does_not_count_a_key_it_cannot_read(catalog, platform):
    r = by(evaluate(make_raw(ssh_keys=["ssh-rsa !!!notbase64"]), catalog, platform), "PQC-OPS-03")[0]
    assert (r["status"], r["observed"]) == ("FAIL", "1 authorized, none readable")


def test_break_glass_looks_at_the_control_plane_pool_only(catalog, platform):
    from conftest import rendered_mc
    raw = make_raw()
    raw["rendered_mc:rendered-worker-1"] = ok(rendered_mc("rendered-worker-1", ssh_keys=[]))
    assert by(evaluate(raw, catalog, platform), "PQC-OPS-03")[0]["status"] == "PASS"
    raw = make_raw(ssh_keys=[])
    raw["rendered_mc:rendered-worker-1"] = ok(rendered_mc("rendered-worker-1"))
    assert by(evaluate(raw, catalog, platform), "PQC-OPS-03")[0]["status"] == "FAIL"


def test_break_glass_unread_is_an_error_never_a_pass_or_a_fail(catalog, platform):
    raw = make_raw()
    raw["machineconfigpools"] = forbidden()
    assert statuses(evaluate(raw, catalog, platform), "PQC-OPS-03") == {"machineconfigpools": "ERROR"}
    raw = make_raw()
    raw["rendered_mc:rendered-master-1"] = forbidden()
    assert set(statuses(evaluate(raw, catalog, platform), "PQC-OPS-03").values()) == {"ERROR"}
    assert set(statuses(evaluate(make_raw(pools=("worker",)), catalog, platform), "PQC-OPS-03").values()) == {"ERROR"}
    assert set(statuses(evaluate(make_raw(pools=()), catalog, platform), "PQC-OPS-03").values()) == {"ERROR"}


def test_break_glass_is_not_scored(catalog, platform):
    control = next(c for c in catalog["controls"] if c["id"] == "PQC-OPS-03")
    assert control["scored"] is False and control["category"] == "Readiness"
    assert "PQC-OPS-03" not in pqc.summarize(evaluate(make_raw(ssh_keys=[]), catalog, platform))["controls"]
