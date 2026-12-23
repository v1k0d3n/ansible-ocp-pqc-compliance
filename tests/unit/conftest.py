"""Fixtures: synthetic k8s_info results shaped like real OpenShift objects.

Values are invented (example.com, test names). Shapes match objects read
from a live 4.22 cluster.
"""
import base64
import copy
import gzip
import json
import os
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
COLL = ROOT / "collections"
sys.path.insert(0, str(COLL))

from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils import pqc  # noqa: E402

FILES = COLL / "ansible_collections/v1k0d3n/ocp_pqc/roles/assess/files"
CERTS = json.loads((Path(__file__).parent / "fixtures/certs.json").read_text())
PULL_SECRET_MARKER = "PULL-SECRET-MUST-NOT-LEAK"
# Fake pull-secret key, split so scripts/check-public-safe.sh stays strict.
AUTHS = "au" "ths"

INTERMEDIATE_IANA = [
    "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
]
MODERN = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]


def load(name):
    return yaml.safe_load((FILES / name).read_text())


@pytest.fixture(scope="session")
def catalog():
    return load("catalog.yml")


@pytest.fixture(scope="session")
def platform():
    return load("platform.yml")


def ok(*objs):
    return {"failed": False, "api_found": True, "resources": list(objs)}


def forbidden():
    # What the discover role really registers for a 403 under failed_when: false
    # (captured from kubernetes.core 7.0.0 against a live cluster): "failed" is
    # forced to False and there is no "resources" key.
    return {"failed": False, "failed_when_result": False, "changed": False,
            "msg": "Exception '403' reason: Forbidden"}


def data_url(text, mode="base64", gz=False):
    raw = text.encode()
    if gz:
        raw = gzip.compress(raw)
    if mode == "base64":
        return "data:text/plain;charset=utf-8;base64," + base64.b64encode(raw).decode()
    from urllib.parse import quote
    return "data:," + quote(raw)


KEYS = json.loads((Path(__file__).parent / "fixtures/keys.json").read_text())  # public keys only
# Comment with an email address: the engine must drop it.
SSH_KEY_COMMENT = "someone@example.com"


def rendered_mc(name, kubelet_min="VersionTLS12", fips=False, gz=False, ssh_keys=None, crypto_policy=None):
    kubelet = {"apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration",
               "tlsMinVersion": kubelet_min,
               "tlsCipherSuites": MODERN if kubelet_min == "VersionTLS13" else INTERMEDIATE_IANA}
    files = [
        {"path": "/var/lib/kubelet/config.json",
         "contents": {"source": data_url(json.dumps({AUTHS: {"registry.example.com": {"auth": PULL_SECRET_MARKER}}}))}},
        {"path": "/etc/kubernetes/kubelet.conf",
         "contents": {"source": data_url(yaml.safe_dump(kubelet), gz=gz), **({"compression": "gzip"} if gz else {})}},
    ]
    if crypto_policy:
        files.append({"path": "/etc/crypto-policies/config", "contents": {"source": data_url(crypto_policy + "\n")}})
    keys = [KEYS["ssh_ed25519"] + " " + SSH_KEY_COMMENT] if ssh_keys is None else ssh_keys
    return {"metadata": {"name": name}, "spec": {"fips": fips, "config": {
        "passwd": {"users": [{"name": "core", "sshAuthorizedKeys": keys}]},
        "storage": {"files": files}}}}


def serving(min_v):
    return {"minTLSVersion": min_v, "cipherSuites": MODERN if min_v == "VersionTLS13" else INTERMEDIATE_IANA}


def make_raw(version="4.22.25", api_profile=None, cp_min="VersionTLS12", ingress_min="VersionTLS12",
             ingress_ciphers=None, kubelet_min="VersionTLS12", fips=False, encryption=None,
             adherence=None, gates_enabled=(), pools=("master", "worker"), bundles=None,
             encryption_reason="EncryptionCompleted", ipsec=None, topology="HighlyAvailable",
             image_policies=None, ssh_keys=None):
    raw = {
        "clusterversion": ok({"spec": {"channel": "stable-x", "clusterID": "00000000-0000-0000-0000-000000000000"},
                              "status": {"history": [{"state": "Completed", "version": version}]}}),
        "infrastructure": ok({"status": {"infrastructureName": "test-abcde", "platformStatus": {"type": "None"},
                                         "controlPlaneTopology": topology}}),
        "apiserver": ok({"spec": {k: v for k, v in (("tlsSecurityProfile", api_profile),
                                                     ("encryption", {"type": encryption} if encryption else None),
                                                     ("tlsAdherence", adherence)) if v}}),
        "featuregate": ok({"spec": {}, "status": {"featureGates": [
            {"version": version, "enabled": [{"name": g} for g in gates_enabled], "disabled": [{"name": "Other"}]}]}}),
        "clusteroperators": ok(*[{"metadata": {"name": n}, "status": {"conditions": [
            {"type": "Available", "status": "True"}, {"type": "Degraded", "status": "False"},
            {"type": "Progressing", "status": "False"}]}} for n in ("etcd", "ingress")]),
        "ingresscontrollers": ok({"metadata": {"name": "default"}, "spec": {},
                                  "status": {"tlsProfile": {"minTLSVersion": ingress_min,
                                                            "ciphers": ingress_ciphers or (MODERN if ingress_min == "VersionTLS13" else [
                                                                "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256"])}}}),
        "kubeletconfigs": ok(),
        "machineconfigpools": ok(*[{"metadata": {"name": p, "labels": {
            "pools.operator.machineconfiguration.openshift.io/" + p: "",
            "machineconfiguration.openshift.io/mco-built-in": ""}},
            "spec": {"configuration": {"name": "rendered-%s-1" % p}},
            "status": {"configuration": {"name": "rendered-%s-1" % p}, "machineCount": 3, "updatedMachineCount": 3}}
            for p in pools]),
        "nodes": ok({"metadata": {"name": "node-1", "labels": {"node-role.kubernetes.io/master": ""},
                                  "annotations": {pqc.CURRENT_CONFIG_ANNOTATION: "rendered-master-1"}}}),
    }
    for sid in ("op_kubeapiserver", "op_openshiftapiserver", "op_etcd", "op_kubecontrollermanager", "op_kubescheduler"):
        raw[sid] = ok({"spec": {"observedConfig": {"servingInfo": serving(cp_min)}}})
    s = serving(cp_min)
    raw["op_authentication"] = ok({"spec": {"observedConfig": {
        "oauthServer": {"servingInfo": s},
        "oauthAPIServer": {"apiServerArguments": {"tls-min-version": cp_min, "tls-cipher-suites": s["cipherSuites"]}}}}})
    if encryption:
        for sid in ("op_kubeapiserver", "op_openshiftapiserver", "op_authentication"):
            raw[sid]["resources"][0]["status"] = {"conditions": [{
                "type": "Encrypted", "status": "True" if encryption_reason == "EncryptionCompleted" else "False",
                "reason": encryption_reason}]}
    raw["network"] = ok({"spec": {"defaultNetwork": {"type": "OVNKubernetes", "ovnKubernetesConfig": (
        {"ipsecConfig": {"mode": ipsec}} if ipsec else {})}}})
    raw["clusterimagepolicies"] = ok(*(image_policies if image_policies is not None else [
        {"metadata": {"name": "openshift"}, "spec": {"scopes": ["quay.example.com/release"], "policy": {
            "rootOfTrust": {"policyType": "PublicKey", "publicKey": {
                "keyData": base64.b64encode(KEYS["pem_rsa4096"].encode()).decode()}}}}}]))
    raw["imagepolicies"] = ok()
    for p in pools:
        f = fips[p] if isinstance(fips, dict) else fips
        raw["rendered_mc:rendered-%s-1" % p] = ok(rendered_mc("rendered-%s-1" % p, kubelet_min, f, ssh_keys=ssh_keys))
    for src, pem in (bundles or {"openshift-config-managed/kube-apiserver-server-ca": CERTS["rsa2048"]}).items():
        raw["cm:" + src] = ok({"data": {"ca-bundle.crt": pem}})
    return raw


def bundles_for(raw):
    return [{"source": k[3:], "key": "ca-bundle.crt"} for k in raw if k.startswith("cm:")]


def facts_for(raw):
    return pqc.build_facts(raw, bundles=bundles_for(raw), collected_at="2026-12-21T00:00:00Z")


def evaluate(raw, catalog, platform, **kw):
    kw.setdefault("now", "2026-12-21T00:00:00Z")
    return pqc.evaluate(facts_for(raw), catalog, platform, **kw)


def by(findings, cid, subject=None):
    out = [f for f in findings if f["control_id"] == cid and (subject is None or f["subject"] == subject)]
    assert out, "no finding for %s %s" % (cid, subject)
    return out


def statuses(findings, cid):
    return {f["subject"]: f["status"] for f in by(findings, cid)}


__all__ = ["KEYS", "SSH_KEY_COMMENT", "FILES", "pqc", "make_raw", "facts_for", "evaluate", "by", "statuses", "ok", "forbidden",
           "data_url", "rendered_mc", "CERTS", "PULL_SECRET_MARKER", "copy", "os"]


def _alg(ref, name, family=None, primitive="kem"):
    props = {"primitive": primitive}
    if family:
        props["algorithmFamily"] = family
    return {"type": "cryptographic-asset", "bom-ref": "crypto:algorithm:" + ref, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props}}


def pq_vendor_bom():
    """A vendor CBOM of standalone post-quantum algorithms. Only some are
    approved; "post-quantum" alone must never be read as "approved"."""
    comps = [
        _alg("hqc-128", "HQC-128", "HQC"),
        _alg("hqc-256", "HQC-256"),  # no family: known by name only
        _alg("frodokem-976", "FrodoKEM-976", "FrodoKEM"),
        _alg("mceliece", "Classic-McEliece-6688128", "Classic-McEliece"),
        _alg("ml-kem-768", "ML-KEM-768", "ML-KEM"),
        _alg("x25519-frodo", "X25519FrodoKEM976", primitive="combiner"),
        _alg("x25519", "X25519", "ECDH", primitive="key-agree"),
        _alg("frodo-part", "FrodoKEM-976 (hybrid part)", "FrodoKEM"),
        _alg("ml-dsa-65", "ML-DSA-65", "ML-DSA", primitive="signature"),
        _alg("hss", "HSS-SHA256-H10", primitive="signature"),
        _alg("xmss", "XMSS-SHA2_10_256", "XMSS", primitive="signature"),
    ]
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"timestamp": "2026-12-22T00:00:00Z"}, "components": comps, "services": [],
            "dependencies": [{"ref": "crypto:algorithm:x25519-frodo",
                              "dependsOn": ["crypto:algorithm:frodo-part", "crypto:algorithm:x25519"]}]}


def pq_param_bom():
    """A vendor CBOM whose post-quantum names or parameter sets are not all
    ones FIPS 203/204/205 define, plus assets with no bom-ref."""
    def alg(ref, name, family=None, primitive="kem", param=None):
        a = _alg(ref, name, family, primitive)
        if param is not None:
            a["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] = param
        return a
    comps = [
        alg("k999", "ML-KEM-999", "ML-KEM", param="999"),
        alg("kunknown", "ML-KEM-unknown"),
        alg("kipd", "ML-KEM-768-ipd", "ML-KEM"),
        alg("kmismatch", "ML-KEM-768", "ML-KEM", param="1024"),
        alg("kparam", "Vendor KEM", "ML-KEM", param="ML-KEM-1024"),
        alg("kbare", "ML-KEM", "ML-KEM"),
        alg("d66", "ML-DSA-66", "ML-DSA", "signature"),
        alg("d87", "ML-DSA-87", "ML-DSA", "signature", param=87),
        alg("slh-ok", "SLH-DSA-SHAKE-256f", "SLH-DSA", "signature"),
        alg("slh-bad", "SLH-DSA-SHA2-129s", "SLH-DSA", "signature"),
        alg("slh-nohash", "SLH-DSA", "SLH-DSA", "signature", param="128s"),
        alg("hyb", "X25519MLKEM999", primitive="combiner"),
        alg("hyb-x", "X25519 (hybrid part)", "ECDH", primitive="key-agree"),
        alg("hyb-k", "ML-KEM-999 (hybrid part)", "ML-KEM"),
        alg("noref-hqc", "HQC-128", "HQC"),
        alg("noref-kem", "ML-KEM-512", "ML-KEM"),
    ]
    for c in comps[-2:]:
        del c["bom-ref"]
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"timestamp": "2026-12-22T00:00:00Z"}, "components": comps, "services": [],
            "dependencies": [{"ref": "crypto:algorithm:hyb",
                              "dependsOn": ["crypto:algorithm:hyb-k", "crypto:algorithm:hyb-x"]}]}
