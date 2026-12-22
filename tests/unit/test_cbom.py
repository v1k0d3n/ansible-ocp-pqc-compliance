"""CycloneDX 1.7 CBOM: schema-valid, accurate, deterministic, public material only."""
import base64
import copy
import json
import ssl

import pytest
from conftest import CERTS, KEYS, SSH_KEY_COMMENT, facts_for, make_raw, pqc

from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils import cbom

# The official schema validator is a dev dependency (requirements-dev.txt).
# CI installs it; a missing validator must fail the run, not skip it.
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

VALIDATOR = JsonStrictValidator(SchemaVersion.V1_7)


def build(raw, platform):
    facts = facts_for(raw)
    return cbom.build_cbom(facts, platform=platform, tool_version="0.0.0",
                           surfaces=pqc.surfaces(facts, platform))


def valid(bom):
    errors = VALIDATOR.validate_str(json.dumps(bom), all_errors=True)
    assert not errors, [str(e) for e in errors]
    assert cbom.check_refs(bom) == []
    return bom


def comps(bom, asset_type):
    return [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == asset_type]


def prop(obj, name):
    for p in obj.get("properties", []):
        if p["name"] == cbom.PROP + name:
            return p["value"]
    return None


def svc(bom, name):
    return next(s for s in bom["services"] if s["name"] == name)


def protocols_of(bom, service_name):
    deps = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    by_ref = {c["bom-ref"]: c for c in bom["components"]}
    return [by_ref[r] for r in deps[svc(bom, service_name)["bom-ref"]] if r.startswith("crypto:protocol:")]


@pytest.mark.parametrize("kw", [
    {},
    {"cp_min": "VersionTLS13", "ingress_min": "VersionTLS13", "kubelet_min": "VersionTLS13"},
    {"ingress_min": "VersionTLS11", "ingress_ciphers": ["ECDHE-RSA-AES128-GCM-SHA256", "AES128-SHA", "DES-CBC3-SHA"]},
    {"version": "5.0.0"},
    {"fips": True},
])
def test_schema_valid_and_refs_resolve(platform, kw):
    valid(build(make_raw(**kw), platform))


def test_deterministic(platform):
    raw = make_raw()
    assert json.dumps(build(raw, platform), sort_keys=True) == json.dumps(build(copy.deepcopy(raw), platform),
                                                                         sort_keys=True)


def test_serial_number_is_a_lower_case_urn_uuid(platform):
    serial = build(make_raw(), platform)["serialNumber"]
    assert serial.startswith("urn:uuid:") and serial == serial.lower()


def test_tls13_only_surface_has_only_a_tls13_protocol(platform):
    bom = valid(build(make_raw(cp_min="VersionTLS13"), platform))
    protos = protocols_of(bom, "kube-apiserver")
    assert [p["cryptoProperties"]["protocolProperties"]["version"] for p in protos] == ["1.3"]


def test_tls11_lists_only_suites_that_tls11_can_use(platform):
    bom = valid(build(make_raw(ingress_min="VersionTLS11", ingress_ciphers=[
        "ECDHE-RSA-AES128-GCM-SHA256", "AES128-SHA", "DES-CBC3-SHA"]), platform))
    by_version = {p["cryptoProperties"]["protocolProperties"]["version"]: p
                  for p in protocols_of(bom, "ingress/default")}
    assert sorted(by_version) == ["1.1", "1.2"]  # no TLS 1.3 suite configured, so no TLS 1.3 claimed
    names11 = {s["name"] for s in by_version["1.1"]["cryptoProperties"]["protocolProperties"]["cipherSuites"]}
    assert names11 == {"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}  # GCM needs TLS 1.2


def test_groups_absent_from_config_are_not_invented(platform):
    """4.x profiles do not set TLS groups: no tlsGroups, and the gap is stated."""
    bom = valid(build(make_raw(cp_min="VersionTLS13"), platform))
    for p in protocols_of(bom, "kube-apiserver"):
        for s in p["cryptoProperties"]["protocolProperties"]["cipherSuites"]:
            assert "tlsGroups" not in s
    assert "not set in the cluster configuration" in prop(svc(bom, "kube-apiserver"), "tls-groups")
    assert not any(c["name"] == "ML-KEM-768" for c in bom["components"])


def test_configured_hybrid_group_is_a_combiner_of_mlkem_and_x25519(platform):
    bom = valid(build(make_raw(version="5.0.0"), platform))
    suites = [s for p in protocols_of(bom, "kube-apiserver")
              for s in p["cryptoProperties"]["protocolProperties"]["cipherSuites"]]
    assert all("X25519MLKEM768" in s.get("tlsGroups", []) for s in suites if s["name"].startswith("TLS_AES"))
    deps = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert deps["crypto:algorithm:x25519mlkem768"] == ["crypto:algorithm:ml-kem-768", "crypto:algorithm:x25519"]
    mlkem = next(c for c in bom["components"] if c["bom-ref"] == "crypto:algorithm:ml-kem-768")
    props = mlkem["cryptoProperties"]["algorithmProperties"]
    assert props["nistQuantumSecurityLevel"] == 3 and mlkem["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.4.2"


def test_reference_test_note_never_claims_this_cluster(platform):
    bom = valid(build(make_raw(cp_min="VersionTLS13"), platform))
    note = prop(svc(bom, "kube-apiserver"), "mlkem-reference-test")
    assert "Not measured on this cluster" in note
    assert prop(svc(bom, "openshift-apiserver"), "mlkem-reference-test") is None  # never tested


def test_fips_mode_withdraws_the_reference_note(platform):
    bom = valid(build(make_raw(cp_min="VersionTLS13", fips=True), platform))
    assert prop(svc(bom, "kube-apiserver"), "mlkem-reference-test").startswith("not assumed: FIPS mode is on")


def test_unreadable_surface_has_no_protocol_and_says_why(platform):
    raw = make_raw()
    raw["op_etcd"] = {"failed": False, "failed_when_result": False, "changed": False}
    bom = valid(build(raw, platform))
    assert protocols_of(bom, "etcd") == []
    assert prop(svc(bom, "etcd"), "not-assessed")


def test_unknown_suite_is_listed_without_algorithms(platform):
    bom = valid(build(make_raw(ingress_ciphers=["ECDHE-RSA-AES128-GCM-SHA256", "MADE-UP-SUITE"]), platform))
    suites = [s for p in protocols_of(bom, "ingress/default")
              for s in p["cryptoProperties"]["protocolProperties"]["cipherSuites"]]
    made_up = next(s for s in suites if s["name"] == "MADE-UP-SUITE")
    assert "algorithms" not in made_up and "identifiers" not in made_up


def test_certificates_link_signature_and_key(platform):
    bom = valid(build(make_raw(bundles={"openshift-config/x": CERTS["rsa2048"] + CERTS["ecp256"]}), platform))
    certs = comps(bom, "certificate")
    assert len(certs) == 2
    for c in certs:
        props = c["cryptoProperties"]["certificateProperties"]
        assert {a["type"] for a in props["relatedCryptographicAssets"]} == {"algorithm", "publicKey"}
        assert prop(c, "found-in") == "openshift-config/x"
    names = {c["name"] for c in comps(bom, "algorithm")}
    assert {"RSA-2048", "EC secp256r1", "sha256WithRSAEncryption", "ecdsa-with-SHA256"} <= names


def test_same_certificate_in_two_bundles_is_one_component(platform):
    bom = valid(build(make_raw(bundles={"openshift-config/a": CERTS["rsa2048"],
                                        "openshift-config/b": CERTS["rsa2048"]}), platform))
    certs = comps(bom, "certificate")
    assert len(certs) == 1 and prop(certs[0], "found-in") == "openshift-config/a; openshift-config/b"


def test_ssh_and_image_keys_are_public_material_only(platform):
    bom = valid(build(make_raw(ssh_keys=[KEYS["ssh_rsa1024"] + " " + SSH_KEY_COMMENT]), platform))
    text = json.dumps(bom)
    assert SSH_KEY_COMMENT not in text
    assert "BEGIN" not in text and KEYS["ssh_rsa1024"].split()[1] not in text
    assert "quay.example.com" not in text  # image policy scopes are left out
    ssh = [c for c in comps(bom, "related-crypto-material") if c["bom-ref"].startswith("crypto:key:ssh:")]
    assert len(ssh) == 1
    rcm = ssh[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert rcm["size"] == 1024 and len(rcm["fingerprint"]["content"]) == 64
    image = [c for c in comps(bom, "related-crypto-material") if c["bom-ref"].startswith("crypto:key:image:")]
    assert image[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] == 4096


def test_ml_dsa_image_key_is_marked_post_quantum(platform):
    # SubjectPublicKeyInfo with the ML-DSA-65 OID and a dummy key (as in test_hosts).
    oid = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])
    alg = bytes([0x30, len(oid)]) + oid
    bits = bytes([0x03, 0x05, 0x00, 1, 2, 3, 4])
    spki = bytes([0x30, len(alg) + len(bits)]) + alg + bits
    pem = "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % base64.b64encode(spki).decode()
    policy = {"metadata": {"name": "pq"}, "spec": {"scopes": [], "policy": {"rootOfTrust": {
        "policyType": "PublicKey", "publicKey": {"keyData": base64.b64encode(pem.encode()).decode()}}}}}
    bom = valid(build(make_raw(image_policies=[policy]), platform))
    alg = next(c for c in comps(bom, "algorithm") if c["name"] == "ML-DSA-65")
    props = alg["cryptoProperties"]["algorithmProperties"]
    assert props["algorithmFamily"] == "ML-DSA" and props["nistQuantumSecurityLevel"] == 3


def test_no_pull_secret_or_raw_objects(platform):
    text = json.dumps(build(make_raw(), platform))
    assert "PULL-SECRET" not in text and ("au" "ths") not in text


def test_check_refs_catches_dangling_and_duplicate_refs(platform):
    bom = build(make_raw(), platform)
    bad = copy.deepcopy(bom)
    bad["dependencies"].append({"ref": "cluster", "dependsOn": ["crypto:algorithm:nope"]})
    bad["components"].append(copy.deepcopy(bad["components"][0]))
    problems = cbom.check_refs(bad)
    assert any("undefined" in p for p in problems) and any("duplicate" in p for p in problems)


def test_cipher_suite_code_points_match_openssl():
    """Our IANA code points agree with the local OpenSSL for every suite it knows."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    known = {c["name"]: c["id"] & 0xFFFF for c in ctx.get_ciphers()}
    checked = 0
    for name, info in cbom._S.items():
        if name in known:
            hi, lo = (int(x, 16) for x in info[1].split(","))
            assert (hi << 8 | lo) == known[name], name
            checked += 1
    assert checked >= 10, "too few suites available in this OpenSSL to cross-check"


def test_every_suite_has_a_unique_iana_name_and_code_point():
    iana = [v[0] for v in cbom._S.values()]
    codes = [v[1] for v in cbom._S.values()]
    assert len(set(iana)) == len(iana) and len(set(codes)) == len(codes)
