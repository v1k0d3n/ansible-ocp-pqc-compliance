"""Write synthetic assessment facts (tests/unit fixtures) for the render test.

Usage: .venv/bin/python tests/integration/make_facts.py <out.json> [baseline|modern|old|measured]
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
from conftest import CERTS, facts_for, make_raw  # noqa: E402

MODERN = {"type": "Modern", "modern": {}}
scenario = sys.argv[2] if len(sys.argv) > 2 else "baseline"
bundles = {"openshift-config-managed/kube-apiserver-server-ca": CERTS["rsa2048"] + CERTS["ecp256"],
           "openshift-config/etcd-ca-bundle": CERTS["expired"]}
if scenario in ("modern", "measured"):
    raw = make_raw(api_profile=MODERN, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                   kubelet_min="VersionTLS13", encryption="aesgcm", bundles=bundles)
elif scenario == "old":
    raw = make_raw(ingress_min="VersionTLS11", ingress_ciphers=["ECDHE-RSA-AES128-GCM-SHA256", "DES-CBC3-SHA", "AES128-SHA"],
                   bundles=bundles)
else:
    raw = make_raw(bundles=bundles)
facts = facts_for(raw)
facts["bundle_purpose"] = {k: "test bundle" for k in bundles}
if scenario == "measured":
    # Shaped like a measurement of 4.22: hybrid accepted, classical too.
    from ansible_collections.v1k0d3n.ocp_pqc.plugins.module_utils.pqc_probe import GROUPS  # noqa: E402

    def tls(where, accepted):
        return {"target": where, "measured_at": "2026-12-21T00:05:00Z", "error": None, "probes": 21,
                "versions": {"TLSv1.3": True, "TLSv1.2": False, "TLSv1.1": False, "TLSv1.0": False},
                "groups_tls13": {g: g in accepted for g in GROUPS}, "groups_tls12": {},
                "chosen_tls13": "X25519MLKEM768", "tls12_auth": None, "inconclusive": {}}
    std = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1", "secp521r1"]
    facts["measurements"] = {"measured_at": "2026-12-21T00:05:00Z", "from": "the Ansible controller", "tls": {
        "kube-apiserver": tls("node node-1 port 6443", std),
        "etcd": tls("node node-1 port 2379", std + ["SecP256r1MLKEM768", "SecP384r1MLKEM1024"]),
        "kube-controller-manager": tls("node node-1 port 10257", std),
        "kube-scheduler": tls("node node-1 port 10259", std),
        "kubelet/master": tls("node node-1 port 10250", std),
        "ingress/default": tls("router default port 443 (a host name no route uses)", std),
        "oauth-server": {"error": "not measured: the cluster Ingress config does not report the OAuth host name "
                                  "(status.componentRoutes)", "measured_at": "2026-12-21T00:05:00Z"},
        "kubelet/worker": {"error": "not measured: no Ready node runs this pool's configuration",
                           "measured_at": "2026-12-21T00:05:00Z"},
        "openshift-apiserver": {"skipped": "runs on the pod network; not reachable from outside the cluster"},
        "oauth-apiserver": {"skipped": "runs on the pod network; not reachable from outside the cluster"}},
        "ssh": {"master": {"node": "node-1", "target": "node node-1 port 22", "measured_at": "2026-12-21T00:05:00Z",
                           "server_version": "SSH-2.0-OpenSSH_9.9",
                           "kex": ["curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256",
                                   "ext-info-s"],
                           "host_key_algorithms": ["rsa-sha2-512", "ecdsa-sha2-nistp256", "ssh-ed25519"]},
                "worker": {"error": "not measured: no Ready node runs this pool's configuration",
                           "measured_at": "2026-12-21T00:05:00Z"}}}
Path(sys.argv[1]).write_text(json.dumps(facts))
print("wrote", sys.argv[1], scenario)
