"""Write synthetic assessment facts (tests/unit fixtures) for the render test.

Usage: .venv/bin/python tests/integration/make_facts.py <out.json> [baseline|modern|old]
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
if scenario == "modern":
    raw = make_raw(api_profile=MODERN, cp_min="VersionTLS13", ingress_min="VersionTLS13",
                   kubelet_min="VersionTLS13", encryption="aesgcm", bundles=bundles)
elif scenario == "old":
    raw = make_raw(ingress_min="VersionTLS11", ingress_ciphers=["ECDHE-RSA-AES128-GCM-SHA256", "DES-CBC3-SHA", "AES128-SHA"],
                   bundles=bundles)
else:
    raw = make_raw(bundles=bundles)
facts = facts_for(raw)
facts["bundle_purpose"] = {k: "test bundle" for k in bundles}
Path(sys.argv[1]).write_text(json.dumps(facts))
print("wrote", sys.argv[1], scenario)
