# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-compliance
# Apache License 2.0 (see LICENSE)
"""CycloneDX 1.7 cryptography bill of materials (CBOM) from assessment facts.

Pure Python, no Ansible imports, tested in tests/unit/test_cbom.py and checked
against the official CycloneDX 1.7 JSON schema in CI.

Rules:
  * Record only what the facts show. A value that was not read is left out
    and the gap is stated in a property, never filled with a default.
  * Configuration is not a handshake. TLS groups appear only when the cluster
    configuration names them; components that use built-in defaults say so.
  * Deterministic. The same facts give byte-identical output: bom-refs come
    from content, every list is sorted, the serial number is derived from
    the cluster id and the collection time.
  * Public material only: algorithms, certificate metadata, public key
    fingerprints. No key bytes, no private material, no key comments, no
    registry scopes.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import uuid

from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils.pqc import fips_state

SPEC_VERSION = "1.7"
PROP = "ocp-pqc:"  # namespace for our CycloneDX properties
TOOL_NAME = "ansible-ocp-pqc-compliance"

# --------------------------------------------------------------------------
# Algorithm registry. Each entry is the CycloneDX algorithmProperties plus an
# optional OID. algorithmFamily and ellipticCurve values must exist in the
# CycloneDX cryptography-defs enums bundled with the 1.7 schema.
# nistQuantumSecurityLevel is set only where the category is defined: the
# FIPS 203/204/205 parameter sets, AES key sizes (categories 1/3/5), and 0
# for quantum-vulnerable public-key algorithms. It is left out for hashes,
# MACs and ChaCha20, where a single category would be our own judgement.
# --------------------------------------------------------------------------


def _alg(name, primitive, functions, family=None, oid=None, **extra):
    props = {"primitive": primitive, "cryptoFunctions": sorted(functions)}
    if family:
        props["algorithmFamily"] = family
    props.update({k: v for k, v in extra.items() if v is not None})
    return {"name": name, "props": props, "oid": oid}


ENC = ("encrypt", "decrypt")
KA = ("keygen", "keyderive")
KEM = ("keygen", "encapsulate", "decapsulate")
SIG = ("sign", "verify")

ALGORITHMS = {
    # Bulk ciphers
    "aes-128-gcm": _alg("AES-128-GCM", "ae", ENC, "AES", "2.16.840.1.101.3.4.1.6", mode="gcm",
                        parameterSetIdentifier="128", classicalSecurityLevel=128, nistQuantumSecurityLevel=1),
    "aes-256-gcm": _alg("AES-256-GCM", "ae", ENC, "AES", "2.16.840.1.101.3.4.1.46", mode="gcm",
                        parameterSetIdentifier="256", classicalSecurityLevel=256, nistQuantumSecurityLevel=5),
    "aes-128-ccm": _alg("AES-128-CCM", "ae", ENC, "AES", "2.16.840.1.101.3.4.1.7", mode="ccm",
                        parameterSetIdentifier="128", classicalSecurityLevel=128, nistQuantumSecurityLevel=1),
    "aes-128-cbc": _alg("AES-128-CBC", "block-cipher", ENC, "AES", "2.16.840.1.101.3.4.1.2", mode="cbc",
                        parameterSetIdentifier="128", classicalSecurityLevel=128, nistQuantumSecurityLevel=1),
    "aes-256-cbc": _alg("AES-256-CBC", "block-cipher", ENC, "AES", "2.16.840.1.101.3.4.1.42", mode="cbc",
                        parameterSetIdentifier="256", classicalSecurityLevel=256, nistQuantumSecurityLevel=5),
    "chacha20-poly1305": _alg("ChaCha20-Poly1305", "ae", ENC, "ChaCha20", "1.2.840.113549.1.9.16.3.18",
                              classicalSecurityLevel=256),
    "3des-cbc": _alg("3DES-EDE-CBC", "block-cipher", ENC, "3DES", "1.2.840.113549.3.7", mode="cbc",
                     classicalSecurityLevel=112),
    # Hashes (TLS PRF / HMAC)
    "sha-1": _alg("SHA-1", "hash", ("digest",), "SHA-1", "1.3.14.3.2.26"),
    "sha-256": _alg("SHA-256", "hash", ("digest",), "SHA-2", "2.16.840.1.101.3.4.2.1", parameterSetIdentifier="256"),
    "sha-384": _alg("SHA-384", "hash", ("digest",), "SHA-2", "2.16.840.1.101.3.4.2.2", parameterSetIdentifier="384"),
    "sha-512": _alg("SHA-512", "hash", ("digest",), "SHA-2", "2.16.840.1.101.3.4.2.3", parameterSetIdentifier="512"),
    # Key establishment
    "ecdhe": _alg("ECDHE", "key-agree", KA, "ECDH", nistQuantumSecurityLevel=0),
    "ffdhe": _alg("DHE", "key-agree", KA, "FFDH", nistQuantumSecurityLevel=0),
    # RFC 7919 named groups. Strength from NIST SP 800-57 Part 1 Table 2
    # (2048 -> 112, 3072 -> 128); 4096 is not in that table, so none is claimed.
    "ffdhe2048": _alg("ffdhe2048", "key-agree", KA, "FFDH", parameterSetIdentifier="2048",
                      classicalSecurityLevel=112, nistQuantumSecurityLevel=0),
    "ffdhe3072": _alg("ffdhe3072", "key-agree", KA, "FFDH", parameterSetIdentifier="3072",
                      classicalSecurityLevel=128, nistQuantumSecurityLevel=0),
    "ffdhe4096": _alg("ffdhe4096", "key-agree", KA, "FFDH", parameterSetIdentifier="4096",
                      nistQuantumSecurityLevel=0),
    "rsa-kt": _alg("RSA key transport", "pke", ENC, "RSAES-PKCS1", "1.2.840.113549.1.1.1",
                   nistQuantumSecurityLevel=0),
    "x25519": _alg("X25519", "key-agree", KA, "ECDH", "1.3.101.110", ellipticCurve="other/Curve25519",
                   classicalSecurityLevel=128, nistQuantumSecurityLevel=0),
    "x448": _alg("X448", "key-agree", KA, "ECDH", "1.3.101.111", ellipticCurve="other/Curve448",
                 classicalSecurityLevel=224, nistQuantumSecurityLevel=0),
    "ecdh-p256": _alg("ECDH P-256", "key-agree", KA, "ECDH", ellipticCurve="nist/P-256",
                      classicalSecurityLevel=128, nistQuantumSecurityLevel=0),
    "ecdh-p384": _alg("ECDH P-384", "key-agree", KA, "ECDH", ellipticCurve="nist/P-384",
                      classicalSecurityLevel=192, nistQuantumSecurityLevel=0),
    "ecdh-p521": _alg("ECDH P-521", "key-agree", KA, "ECDH", ellipticCurve="nist/P-521",
                      classicalSecurityLevel=256, nistQuantumSecurityLevel=0),
    # RFC 8734 Brainpool groups for TLS 1.3.
    "ecdh-brainpoolp256r1": _alg("ECDH brainpoolP256r1", "key-agree", KA, "ECDH",
                                 ellipticCurve="brainpool/brainpoolP256r1", classicalSecurityLevel=128,
                                 nistQuantumSecurityLevel=0),
    "ecdh-brainpoolp384r1": _alg("ECDH brainpoolP384r1", "key-agree", KA, "ECDH",
                                 ellipticCurve="brainpool/brainpoolP384r1", classicalSecurityLevel=192,
                                 nistQuantumSecurityLevel=0),
    "ecdh-brainpoolp512r1": _alg("ECDH brainpoolP512r1", "key-agree", KA, "ECDH",
                                 ellipticCurve="brainpool/brainpoolP512r1", classicalSecurityLevel=256,
                                 nistQuantumSecurityLevel=0),
    "ml-kem-512": _alg("ML-KEM-512", "kem", KEM, "ML-KEM", "2.16.840.1.101.3.4.4.1",
                       parameterSetIdentifier="512", nistQuantumSecurityLevel=1),
    "ml-kem-768": _alg("ML-KEM-768", "kem", KEM, "ML-KEM", "2.16.840.1.101.3.4.4.2",
                       parameterSetIdentifier="768", nistQuantumSecurityLevel=3),
    "ml-kem-1024": _alg("ML-KEM-1024", "kem", KEM, "ML-KEM", "2.16.840.1.101.3.4.4.3",
                        parameterSetIdentifier="1024", nistQuantumSecurityLevel=5),
    # Hybrid TLS groups: combiners of ML-KEM and a classical ECDH share.
    "x25519mlkem768": _alg("X25519MLKEM768", "combiner", KEM),
    "secp256r1mlkem768": _alg("SecP256r1MLKEM768", "combiner", KEM),
    "secp384r1mlkem1024": _alg("SecP384r1MLKEM1024", "combiner", KEM),
    # TLS 1.2 authentication (the certificate key does the signing)
    "ecdsa": _alg("ECDSA", "signature", SIG, "ECDSA", nistQuantumSecurityLevel=0),
    "rsa-pkcs1-sig": _alg("RSASSA-PKCS1-v1_5", "signature", SIG, "RSASSA-PKCS1", nistQuantumSecurityLevel=0),
}

COMBINERS = {
    "x25519mlkem768": ("ml-kem-768", "x25519"),
    "secp256r1mlkem768": ("ml-kem-768", "ecdh-p256"),
    "secp384r1mlkem1024": ("ml-kem-1024", "ecdh-p384"),
}

# TLS named groups (IANA names, case-insensitive) -> algorithm keys.
TLS_GROUPS = {
    "x25519mlkem768": "x25519mlkem768", "secp256r1mlkem768": "secp256r1mlkem768",
    "secp384r1mlkem1024": "secp384r1mlkem1024",
    "x25519": "x25519", "x448": "x448",
    "secp256r1": "ecdh-p256", "prime256v1": "ecdh-p256", "p-256": "ecdh-p256",
    "secp384r1": "ecdh-p384", "p-384": "ecdh-p384",
    "secp521r1": "ecdh-p521", "p-521": "ecdh-p521",
    "mlkem512": "ml-kem-512", "mlkem768": "ml-kem-768", "mlkem1024": "ml-kem-1024",
    "ffdhe2048": "ffdhe2048", "ffdhe3072": "ffdhe3072", "ffdhe4096": "ffdhe4096",
    "brainpoolp256r1tls13": "ecdh-brainpoolp256r1", "brainpoolp384r1tls13": "ecdh-brainpoolp384r1",
    "brainpoolp512r1tls13": "ecdh-brainpoolp512r1",
}

# Certificate signature algorithm OIDs -> (name, family, hash key or None).
SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "RSASSA-PKCS1", "sha-1"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "RSASSA-PKCS1", "sha-256"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", "RSASSA-PKCS1", "sha-384"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", "RSASSA-PKCS1", "sha-512"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "RSASSA-PSS", None),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "ECDSA", "sha-1"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "ECDSA", "sha-256"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "ECDSA", "sha-384"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "ECDSA", "sha-512"),
    "1.3.101.112": ("Ed25519", "EdDSA", None),
    "1.3.101.113": ("Ed448", "EdDSA", None),
}
ML_DSA = {"ML-DSA-44": ("44", 2, "2.16.840.1.101.3.4.3.17"), "ML-DSA-65": ("65", 3, "2.16.840.1.101.3.4.3.18"),
          "ML-DSA-87": ("87", 5, "2.16.840.1.101.3.4.3.19")}
SLH_DSA_LEVEL = {"128": 1, "192": 3, "256": 5}
CURVES = {"secp256r1": ("nist/P-256", 128), "prime256v1": ("nist/P-256", 128), "secp384r1": ("nist/P-384", 192),
          "secp521r1": ("nist/P-521", 256), "nistp256": ("nist/P-256", 128), "nistp384": ("nist/P-384", 192),
          "nistp521": ("nist/P-521", 256)}
# SP 800-57 Part 1 Table 2 (RSA / finite-field sizes with a listed strength).
RSA_STRENGTH = {1024: 80, 2048: 112, 3072: 128, 7680: 192, 15360: 256}

# --------------------------------------------------------------------------
# TLS cipher suites. Key: OpenSSL name. Value: (IANA name, code point, kex,
# auth, bulk, hash, TLS 1.2+ only). Code points from the IANA TLS Cipher
# Suites registry (RFC 5246, 5288, 5289, 7905, 8446).
# --------------------------------------------------------------------------
_S = {
    "TLS_AES_128_GCM_SHA256": ("TLS_AES_128_GCM_SHA256", "0x13,0x01", None, None, "aes-128-gcm", "sha-256"),
    "TLS_AES_256_GCM_SHA384": ("TLS_AES_256_GCM_SHA384", "0x13,0x02", None, None, "aes-256-gcm", "sha-384"),
    "TLS_CHACHA20_POLY1305_SHA256": ("TLS_CHACHA20_POLY1305_SHA256", "0x13,0x03", None, None,
                                     "chacha20-poly1305", "sha-256"),
    "TLS_AES_128_CCM_SHA256": ("TLS_AES_128_CCM_SHA256", "0x13,0x04", None, None, "aes-128-ccm", "sha-256"),
    "ECDHE-ECDSA-AES128-GCM-SHA256": ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "0xC0,0x2B", "ecdhe", "ecdsa",
                                      "aes-128-gcm", "sha-256"),
    "ECDHE-RSA-AES128-GCM-SHA256": ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "0xC0,0x2F", "ecdhe", "rsa-pkcs1-sig",
                                    "aes-128-gcm", "sha-256"),
    "ECDHE-ECDSA-AES256-GCM-SHA384": ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "0xC0,0x2C", "ecdhe", "ecdsa",
                                      "aes-256-gcm", "sha-384"),
    "ECDHE-RSA-AES256-GCM-SHA384": ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "0xC0,0x30", "ecdhe", "rsa-pkcs1-sig",
                                    "aes-256-gcm", "sha-384"),
    "ECDHE-ECDSA-CHACHA20-POLY1305": ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "0xCC,0xA9", "ecdhe",
                                      "ecdsa", "chacha20-poly1305", "sha-256"),
    "ECDHE-RSA-CHACHA20-POLY1305": ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "0xCC,0xA8", "ecdhe",
                                    "rsa-pkcs1-sig", "chacha20-poly1305", "sha-256"),
    "DHE-RSA-AES128-GCM-SHA256": ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "0x00,0x9E", "ffdhe", "rsa-pkcs1-sig",
                                  "aes-128-gcm", "sha-256"),
    "DHE-RSA-AES256-GCM-SHA384": ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "0x00,0x9F", "ffdhe", "rsa-pkcs1-sig",
                                  "aes-256-gcm", "sha-384"),
    "DHE-RSA-CHACHA20-POLY1305": ("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "0xCC,0xAA", "ffdhe",
                                  "rsa-pkcs1-sig", "chacha20-poly1305", "sha-256"),
    "ECDHE-ECDSA-AES128-SHA256": ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "0xC0,0x23", "ecdhe", "ecdsa",
                                  "aes-128-cbc", "sha-256"),
    "ECDHE-RSA-AES128-SHA256": ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "0xC0,0x27", "ecdhe", "rsa-pkcs1-sig",
                                "aes-128-cbc", "sha-256"),
    "ECDHE-ECDSA-AES256-SHA384": ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "0xC0,0x24", "ecdhe", "ecdsa",
                                  "aes-256-cbc", "sha-384"),
    "ECDHE-RSA-AES256-SHA384": ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "0xC0,0x28", "ecdhe", "rsa-pkcs1-sig",
                                "aes-256-cbc", "sha-384"),
    "ECDHE-ECDSA-AES128-SHA": ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "0xC0,0x09", "ecdhe", "ecdsa",
                               "aes-128-cbc", "sha-1"),
    "ECDHE-RSA-AES128-SHA": ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "0xC0,0x13", "ecdhe", "rsa-pkcs1-sig",
                             "aes-128-cbc", "sha-1"),
    "ECDHE-ECDSA-AES256-SHA": ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "0xC0,0x0A", "ecdhe", "ecdsa",
                               "aes-256-cbc", "sha-1"),
    "ECDHE-RSA-AES256-SHA": ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "0xC0,0x14", "ecdhe", "rsa-pkcs1-sig",
                             "aes-256-cbc", "sha-1"),
    "AES128-GCM-SHA256": ("TLS_RSA_WITH_AES_128_GCM_SHA256", "0x00,0x9C", "rsa-kt", None, "aes-128-gcm", "sha-256"),
    "AES256-GCM-SHA384": ("TLS_RSA_WITH_AES_256_GCM_SHA384", "0x00,0x9D", "rsa-kt", None, "aes-256-gcm", "sha-384"),
    "AES128-SHA256": ("TLS_RSA_WITH_AES_128_CBC_SHA256", "0x00,0x3C", "rsa-kt", None, "aes-128-cbc", "sha-256"),
    "AES256-SHA256": ("TLS_RSA_WITH_AES_256_CBC_SHA256", "0x00,0x3D", "rsa-kt", None, "aes-256-cbc", "sha-256"),
    "AES128-SHA": ("TLS_RSA_WITH_AES_128_CBC_SHA", "0x00,0x2F", "rsa-kt", None, "aes-128-cbc", "sha-1"),
    "AES256-SHA": ("TLS_RSA_WITH_AES_256_CBC_SHA", "0x00,0x35", "rsa-kt", None, "aes-256-cbc", "sha-1"),
    "DES-CBC3-SHA": ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "0x00,0x0A", "rsa-kt", None, "3des-cbc", "sha-1"),
    "ECDHE-RSA-DES-CBC3-SHA": ("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "0xC0,0x12", "ecdhe", "rsa-pkcs1-sig",
                               "3des-cbc", "sha-1"),
}
SUITES = {}
for _ossl, _v in _S.items():
    SUITES[_ossl.upper()] = _v
    SUITES[_v[0].upper()] = _v

TLS13_SUITES = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256"}
TLS_VERSIONS = {"VersionTLS10": ("1.0", 10), "VersionTLS11": ("1.1", 11),
                "VersionTLS12": ("1.2", 12), "VersionTLS13": ("1.3", 13)}

PURPOSE = {
    "kube-apiserver": "Kubernetes API: clients, nodes and operators",
    "openshift-apiserver": "OpenShift API (aggregated behind the Kubernetes API)",
    "oauth-apiserver": "OAuth API (aggregated behind the Kubernetes API)",
    "oauth-server": "User login (OAuth server)",
    "etcd": "Cluster datastore (etcd): client and peer traffic",
    "kube-controller-manager": "Controller manager secure port (metrics and health checks)",
    "kube-scheduler": "Scheduler secure port (metrics and health checks)",
}


# --------------------------------------------------------------------------
# Builder
# --------------------------------------------------------------------------

def _h(*parts):
    return hashlib.sha256("\x00".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


def _props(**kw):
    return [{"name": PROP + k.replace("_", "-"), "value": str(v)}
            for k, v in sorted(kw.items()) if v not in (None, "", [], {})]


class _Bom:
    def __init__(self):
        self.components = {}
        self.services = {}
        self.deps = {}

    def dep(self, ref, *on):
        self.deps.setdefault(ref, set()).update(x for x in on if x)

    def algorithm(self, key):
        ref = "crypto:algorithm:%s" % key
        if ref not in self.components:
            spec = ALGORITHMS[key]
            cp = {"assetType": "algorithm", "algorithmProperties": dict(spec["props"])}
            if spec["oid"]:
                cp["oid"] = spec["oid"]
            self.components[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": spec["name"],
                                    "cryptoProperties": cp}
            self.dep(ref)
            for part in COMBINERS.get(key, ()):
                self.dep(ref, self.algorithm(part))
        return ref

    def custom_algorithm(self, key, name, props, oid=None):
        ref = "crypto:algorithm:%s" % key
        if ref not in self.components:
            cp = {"assetType": "algorithm", "algorithmProperties": props}
            if oid:
                cp["oid"] = oid
            self.components[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                                    "cryptoProperties": cp}
            self.dep(ref)
        return ref

    # Public key algorithms, from a key_type/key_size pair as the engine reports them.
    def key_algorithm(self, key_type, key_size):
        kt = key_type or "unknown"
        if kt == "RSA":
            props = {"primitive": "pke", "cryptoFunctions": sorted(ENC + SIG), "nistQuantumSecurityLevel": 0}
            if key_size:
                props["parameterSetIdentifier"] = str(key_size)
            if key_size in RSA_STRENGTH:
                props["classicalSecurityLevel"] = RSA_STRENGTH[key_size]
            return self.custom_algorithm("rsa-%s" % (key_size or "unknown"), "RSA-%s" % (key_size or "unknown"),
                                         props, "1.2.840.113549.1.1.1")
        if kt.startswith("EC-"):
            curve = kt[3:]
            props = {"primitive": "signature", "cryptoFunctions": sorted(SIG), "algorithmFamily": "ECDSA",
                     "nistQuantumSecurityLevel": 0}
            if curve in CURVES:
                props["ellipticCurve"], props["classicalSecurityLevel"] = CURVES[curve]
            return self.custom_algorithm("ec-%s" % curve.lower(), "EC %s" % curve, props, "1.2.840.10045.2.1")
        if kt in ("Ed25519", "Ed448"):
            props = {"primitive": "signature", "cryptoFunctions": sorted(SIG), "algorithmFamily": "EdDSA",
                     "ellipticCurve": "other/%s" % kt, "classicalSecurityLevel": 128 if kt == "Ed25519" else 224,
                     "nistQuantumSecurityLevel": 0}
            return self.custom_algorithm(kt.lower(), kt, props, "1.3.101.112" if kt == "Ed25519" else "1.3.101.113")
        if kt == "DSA":
            props = {"primitive": "signature", "cryptoFunctions": sorted(SIG), "algorithmFamily": "DSA",
                     "nistQuantumSecurityLevel": 0}
            if key_size:
                props["parameterSetIdentifier"] = str(key_size)
            return self.custom_algorithm("dsa-%s" % (key_size or "unknown"), "DSA-%s" % (key_size or "unknown"),
                                         props, "1.2.840.10040.4.1")
        return self.pq_signature(kt)

    def pq_signature(self, name):
        if name in ML_DSA:
            pset, level, oid = ML_DSA[name]
            return self.custom_algorithm(name.lower(), name, {
                "primitive": "signature", "cryptoFunctions": sorted(SIG), "algorithmFamily": "ML-DSA",
                "parameterSetIdentifier": pset, "nistQuantumSecurityLevel": level}, oid)
        if name.startswith("SLH-DSA-"):
            size = name.split("-")[3][:3]
            props = {"primitive": "signature", "cryptoFunctions": sorted(SIG), "algorithmFamily": "SLH-DSA",
                     "parameterSetIdentifier": name[len("SLH-DSA-"):]}
            if size in SLH_DSA_LEVEL:
                props["nistQuantumSecurityLevel"] = SLH_DSA_LEVEL[size]
            return self.custom_algorithm(name.lower(), name, props)
        return self.custom_algorithm("unrecognized-%s" % _h(name), name,
                                     {"primitive": "unknown", "cryptoFunctions": ["unknown"]})

    def signature_algorithm(self, sig_name, sig_oid):
        from_pq = {v[2]: k for k, v in ML_DSA.items()}
        if sig_oid in from_pq:
            return self.pq_signature(from_pq[sig_oid])
        if (sig_name or "").startswith("SLH-DSA-"):
            return self.pq_signature(sig_name)
        if sig_oid in SIGNATURE_OIDS:
            name, family, hkey = SIGNATURE_OIDS[sig_oid]
            props = {"primitive": "signature", "cryptoFunctions": sorted(SIG), "algorithmFamily": family,
                     "nistQuantumSecurityLevel": 0}
            ref = self.custom_algorithm("sig-%s" % sig_oid, name, props, sig_oid)
            if hkey:
                self.dep(ref, self.algorithm(hkey))
            return ref
        return self.custom_algorithm("sig-%s" % (sig_oid or _h(sig_name)), sig_name or sig_oid or "unknown",
                                     {"primitive": "signature", "cryptoFunctions": sorted(SIG)}, sig_oid)

    def public_key(self, ref, name, key_type, key_size, fingerprint_hex=None, **props):
        alg = self.key_algorithm(key_type, key_size)
        rcm = {"type": "public-key", "relatedCryptographicAssets": [{"type": "algorithm", "ref": alg}]}
        if key_size:
            rcm["size"] = int(key_size)
        if fingerprint_hex:
            rcm["fingerprint"] = {"alg": "SHA-256", "content": fingerprint_hex}
        comp = self.components.get(ref)
        if comp is None:
            comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                    "cryptoProperties": {"assetType": "related-crypto-material",
                                         "relatedCryptoMaterialProperties": rcm}}
            self.components[ref] = comp
        _merge_props(comp, props)
        self.dep(ref, alg)
        return ref

    def certificate(self, cert, found_in, purpose):
        ref = "crypto:certificate:%s" % (cert.get("sha256") or _h(cert.get("issuer"), cert.get("serial")))[:16]
        comp = self.components.get(ref)
        if comp is None:
            sig = self.signature_algorithm(cert.get("signature_algorithm"), cert.get("signature_oid"))
            key = self.public_key("crypto:key:certificate:%s" % ref.rsplit(":", 1)[1],
                                  "Public key of %s" % cert.get("subject"), cert.get("key_type"),
                                  cert.get("key_size"))
            props = {"certificateFormat": "X.509", "subjectName": cert.get("subject"),
                     "issuerName": cert.get("issuer"), "notValidBefore": cert.get("not_before"),
                     "notValidAfter": cert.get("not_after"),
                     "relatedCryptographicAssets": [{"type": "algorithm", "ref": sig},
                                                    {"type": "publicKey", "ref": key}]}
            if cert.get("serial_number"):
                props["serialNumber"] = cert["serial_number"]
            comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": cert.get("subject") or "certificate",
                    "cryptoProperties": {"assetType": "certificate",
                                         "certificateProperties": {k: v for k, v in props.items() if v}}}
            if cert.get("sha256"):
                comp["hashes"] = [{"alg": "SHA-256", "content": cert["sha256"]}]
            self.components[ref] = comp
            self.dep(ref, sig, key)
        _merge_props(comp, {"found_in": found_in, "purpose": purpose, "is_ca": str(bool(cert.get("is_ca"))).lower()})
        return ref

    def service(self, ref, name, group, depends, **props):
        svc = {"bom-ref": ref, "name": name, "group": group, "properties": _props(**props)}
        if not svc["properties"]:
            del svc["properties"]
        self.services[ref] = svc
        self.dep(ref, *depends)
        return ref


def _merge_props(comp, values):
    """Add properties; a property seen again with a new value is joined, sorted."""
    have = {p["name"]: p for p in comp.setdefault("properties", [])}
    for p in _props(**values):
        if p["name"] in have:
            vals = set(have[p["name"]]["value"].split("; ")) | {p["value"]}
            have[p["name"]]["value"] = "; ".join(sorted(vals))
        else:
            comp["properties"].append(p)
            have[p["name"]] = p
    if not comp["properties"]:
        del comp["properties"]


def _suite(bom, name, groups_refs, version):
    """One CycloneDX cipherSuite for a configured suite name."""
    entry = {"name": name}
    info = SUITES.get((name or "").upper())
    if not info:
        return entry  # unknown name: listed as configured, no algorithms claimed
    iana, code, kex, auth, bulk, hsh = info
    entry["name"] = iana
    entry["identifiers"] = code.split(",")
    algs = [bom.algorithm(k) for k in (kex, auth, bulk, hsh) if k]
    entry["algorithms"] = sorted(algs)
    if groups_refs is not None and (version == "1.3" or kex == "ecdhe"):
        entry["tlsGroups"] = sorted(groups_refs)
    return entry


MEASURED_VERSION = {"1.0": "TLSv1.0", "1.1": "TLSv1.1", "1.2": "TLSv1.2", "1.3": "TLSv1.3"}


def _group_list(bom, groups):
    """(names, algorithm refs) for a list of TLS group names, or (None, set())."""
    if groups is None:
        return None, set()
    refs = set()
    for g in groups:
        key = TLS_GROUPS.get(str(g).lower())
        if key:
            refs.add(bom.algorithm(key))
    return [str(g) for g in groups], refs


def measured_ok(surface):
    m = surface.get("measured")
    return m if m and not m.get("skipped") and not m.get("error") else None


def _tls_protocols(bom, surface):
    """Protocol components for one TLS surface, one per TLS version allowed.
    With a handshake measurement, the groups per version are the ones the
    server accepted, and a version the server accepted is listed even if
    the configuration says it is not allowed."""
    minimum = TLS_VERSIONS.get(surface.get("min"))
    ciphers = surface.get("ciphers") or []
    m = measured_ok(surface)
    if not minimum and not m:
        return []
    configured = _group_list(bom, surface.get("groups"))
    measured_groups = {}
    if m:
        for label, key in (("1.3", "groups_tls13"), ("1.2", "groups_tls12")):
            if m.get(key):
                measured_groups[label] = _group_list(
                    bom, sorted(g for g, v in m[key].items() if v is True))
    refs = []
    for label, level in (("1.0", 10), ("1.1", 11), ("1.2", 12), ("1.3", 13)):
        accepted = (m.get("versions") or {}).get(MEASURED_VERSION[label]) if m else None
        if accepted is False or (accepted is None and (not minimum or level < minimum[1])):
            continue
        group_names, group_refs = measured_groups.get(label) or configured
        if level == 13:
            names = [c for c in ciphers if str(c).upper() in TLS13_SUITES]
            if not names and minimum and minimum[1] < 13 and accepted is not True:
                continue  # no TLS 1.3 suite configured: not evidence of TLS 1.3
        else:
            names = [c for c in ciphers if str(c).upper() not in TLS13_SUITES]
            if level < 12:  # AEAD and SHA-2 MAC suites need TLS 1.2
                names = [c for c in names if (SUITES.get(str(c).upper()) or (None,) * 6)[4] in
                         ("aes-128-cbc", "aes-256-cbc", "3des-cbc")
                         and (SUITES.get(str(c).upper()) or (None,) * 6)[5] == "sha-1"]
        suites = [_suite(bom, c, group_names, label) for c in names]
        suites.sort(key=lambda s: s["name"])
        body = {"type": "tls", "version": label, "cipherSuites": suites}
        algs = sorted({a for s in suites for a in s.get("algorithms", [])} | group_refs)
        body["relatedCryptographicAssets"] = [{"type": "algorithm", "ref": a} for a in algs]
        if not body["relatedCryptographicAssets"]:
            del body["relatedCryptographicAssets"]
        ref = "crypto:protocol:tls-%s:%s" % (label, _h(label, sorted(names), group_names))
        if ref not in bom.components:
            bom.components[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": "TLS %s" % label,
                                   "cryptoProperties": {"assetType": "protocol", "protocolProperties": body}}
            bom.dep(ref, *algs)
        refs.append(ref)
    return refs


def build_cbom(facts, platform=None, tool_version=None, surfaces=None):
    """Return the CBOM as a dict. `surfaces` is pqc.surfaces(facts, platform)."""
    bom = _Bom()
    cluster = facts.get("cluster") or {}
    release = "%s.%s" % (cluster.get("major"), cluster.get("minor"))
    verified = set(((platform or {}).get("mlkem_verified") or {}).get(release) or [])
    fips = fips_state(facts)
    root = "cluster"

    # TLS serving surfaces
    for s in surfaces or []:
        name = s["surface"]
        kind = s["kind"]
        m = measured_ok(s)
        refs = [] if (s.get("error") and not m) else _tls_protocols(bom, s)
        if kind == "ingress":
            purpose = "Application routes (IngressController %s)" % s["subject"]
        elif kind == "kubelet":
            purpose = "Node agent API (kubelet) on pool %s" % s["subject"]
        else:
            purpose = PURPOSE.get(name, name)
        groups_note = None
        if m:
            groups_note = "measured by handshake: accepted groups are listed per TLS version"
        elif s.get("groups") is None and refs:
            groups_note = "not set in the cluster configuration; the component's built-in default applies (not read)"
        raw = s.get("measured") or {}
        bom.service("service:%s" % name, name, kind, refs,
                    purpose=purpose, where_used=name, evidence_basis=s.get("basis"),
                    minimum_tls=TLS_VERSIONS.get(s.get("min"), (None,))[0], tls_groups=groups_note,
                    mlkem_reference_test=None if m else _mlkem_note(name in verified and refs, release, fips),
                    measured=_measured_note(raw) if m else None,
                    measurement_failed=raw.get("error") or raw.get("skipped"),
                    profile_note=s.get("note"), not_assessed=s.get("error"),
                    caveat=s.get("manual_reason"))

    # Certificates in the CA bundles that were read
    purposes = facts.get("bundle_purpose") or {}
    for bundle in facts.get("certificates") or []:
        src = bundle.get("source")
        base = "/".join(str(src).split("/")[:2])
        purpose = purposes.get(src) or purposes.get(base)
        for cert in bundle.get("certs") or []:
            bom.dep(root, bom.certificate(cert, src, purpose))

    # SSH: authorized keys in rendered MachineConfigs, per pool
    measured = (facts.get("measurements") or {}).get("ssh") or {}
    for pool in facts.get("pools") or []:
        ssh = pool.get("ssh") or {}
        keys = []
        for k in ssh.get("authorized_keys") or []:
            if k.get("error") or not k.get("fingerprint"):
                continue
            fp = _fp_hex(k["fingerprint"])
            key_type, key_size = _ssh_key_type(k)
            ref = "crypto:key:ssh:%s" % (fp or _h(k["fingerprint"]))[:16]
            keys.append(bom.public_key(ref, "SSH %s key (%s)" % (k.get("type"), k.get("user") or "user"),
                                       key_type, key_size, fp, ssh_key_type=k.get("type"),
                                       used_by="sshd/%s" % pool["name"], user=k.get("user")))
        m = measured.get(pool["name"]) or {}
        bom.service("service:sshd/%s" % pool["name"], "sshd/%s" % pool["name"], "ssh", keys,
                    purpose="Node shell access (sshd) on pool %s" % pool["name"],
                    where_used="sshd/%s" % pool["name"],
                    crypto_policy=ssh.get("crypto_policy"),
                    ssh_kex_offered=", ".join(m.get("kex") or []) or None,
                    ssh_host_key_algorithms=", ".join(m.get("host_key_algorithms") or []) or None,
                    ssh_kex=None if m.get("kex") else "not measured (run with pqc_measure=true)",
                    not_assessed=ssh.get("error"))

    # Image signature trust roots
    images = facts.get("image_policies") or {}
    for pol in images.get("policies") or []:
        keys = []
        for k in pol.get("keys") or []:
            if k.get("error"):
                continue
            ident = k.get("sha256") or k.get("cert_sha256") or _h(pol.get("name"), k.get("role"))
            ref = "crypto:key:image:%s" % ident[:16]
            keys.append(bom.public_key(ref, "Image signature trust root %s (%s)" % (pol.get("name"), k.get("role")),
                                       k.get("key_type"), k.get("key_size"), k.get("sha256"),
                                       used_by="image-policy/%s" % pol.get("name"), role=k.get("role")))
        bom.service("service:image-policy/%s" % pol.get("name"), "image-policy/%s" % pol.get("name"),
                    "image-signing", keys,
                    purpose="Verifies image signatures before pull (%s policy)" % pol.get("scope"),
                    where_used="image-policy/%s" % pol.get("name"), policy_type=pol.get("policy_type"),
                    not_assessed=pol.get("error"))

    for ref in bom.services:
        bom.dep(root, ref)

    unread = sorted(k for k, v in (facts.get("sources") or {}).items() if not v.get("ok"))
    metadata = {
        "timestamp": facts.get("collected_at"),
        "tools": {"components": [{"type": "application", "bom-ref": "tool:%s" % TOOL_NAME, "name": TOOL_NAME,
                                  "version": str(tool_version or "unknown")}]},
        "component": {"type": "platform", "bom-ref": root, "name": "OpenShift",
                      "version": str(cluster.get("version") or "unknown"),
                      "properties": _props(cluster_id=cluster.get("cluster_id"), platform=cluster.get("platform"),
                                           control_plane_topology=cluster.get("control_plane_topology"))},
        "properties": _props(
            inventory_method=("Read-only: cluster configuration, operator status, rendered MachineConfigs and CA "
                              "bundles. Not a network scan."),
            unread_sources=", ".join(unread) or None,
            coverage=("TLS serving surfaces, CA bundle certificates, SSH authorized keys and image signature trust "
                      "roots. The project README lists what is not checked."),
        ),
    }
    if not metadata["component"]["properties"]:
        del metadata["component"]["properties"]
    if not metadata["timestamp"]:
        del metadata["timestamp"]

    serial = uuid.uuid5(uuid.NAMESPACE_URL, "ocp-pqc:%s:%s" % (cluster.get("cluster_id"), facts.get("collected_at")))
    components = sorted(bom.components.values(), key=lambda c: c["bom-ref"])
    for c in components:
        if "properties" in c:
            c["properties"].sort(key=lambda p: p["name"])
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial.urn,
        "version": 1,
        "metadata": metadata,
        "components": components,
        "services": sorted(bom.services.values(), key=lambda s: s["bom-ref"]),
        "dependencies": [{"ref": r, "dependsOn": sorted(d)} for r, d in sorted(bom.deps.items())],
    }


def _measured_note(raw):
    count = len(raw.get("inconclusive") or {})
    return "%s from %s, inconclusive probes: %d" % (raw.get("measured_at"), raw.get("target"), count)


def _mlkem_note(tested, release, fips):
    """What the project's own handshake test says about this surface. Never a claim about this cluster."""
    if not tested:
        return None
    if fips != "off":
        return ("not assumed: FIPS mode is %s on this cluster, and the reference test on OpenShift %s "
                "ran with FIPS off" % (fips, release))
    return ("X25519MLKEM768 was accepted by this component in the project's reference handshake test on "
            "OpenShift %s (FIPS off). Not measured on this cluster." % release)


def _fp_hex(fingerprint):
    """'SHA256:<base64>' (OpenSSH) -> lower-case hex, or None."""
    if not str(fingerprint).startswith("SHA256:"):
        return None
    b64 = fingerprint[7:]
    try:
        return base64.b64decode(b64 + "=" * (-len(b64) % 4)).hex()
    except (binascii.Error, ValueError):
        return None


def _ssh_key_type(key):
    """Map an SSH key type to the engine's key_type names."""
    t = (key.get("type") or "").replace("-cert-v01@openssh.com", "")
    bits = key.get("bits")
    if t in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"):
        return "RSA", bits
    if t == "ssh-dss":
        return "DSA", bits
    if t.startswith("ecdsa-sha2-") or t.startswith("sk-ecdsa-sha2-"):
        curve = t.split("-")[-1].replace("@openssh.com", "")
        return "EC-%s" % {"nistp256": "secp256r1", "nistp384": "secp384r1", "nistp521": "secp521r1"}.get(curve, curve), bits
    if t in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        return "Ed25519", 256
    if t == "ssh-ed448":
        return "Ed448", 456
    return t or "unknown", bits


def check_refs(bom):
    """Every bom-ref used is defined once. The schema does not check this. Returns a list of problems."""
    problems = []
    # metadata.component, tools and bom-refs are optional in CycloneDX: a
    # vendor CBOM may leave them out.
    metadata = bom.get("metadata") or {}
    tools = metadata.get("tools") or {}
    items = [metadata.get("component") or {}]
    items += (tools.get("components") or []) if isinstance(tools, dict) else []
    items += (bom.get("components") or []) + (bom.get("services") or [])
    defined = [i["bom-ref"] for i in items if isinstance(i, dict) and i.get("bom-ref")]
    dupes = sorted({r for r in defined if defined.count(r) > 1})
    if dupes:
        problems.append("duplicate bom-refs: %s" % ", ".join(dupes))
    known = set(defined)
    used = set()
    for d in bom.get("dependencies", []):
        used.add(d["ref"])
        used.update(d.get("dependsOn", []))
    for c in bom.get("components", []):
        cp = c.get("cryptoProperties", {})
        for section in cp.values():
            if not isinstance(section, dict):
                continue
            for r in section.get("relatedCryptographicAssets", []):
                used.add(r["ref"])
            for s in section.get("cipherSuites", []):
                used.update(s.get("algorithms", []))
    missing = sorted(used - known)
    if missing:
        problems.append("undefined bom-refs: %s" % ", ".join(missing))
    return problems
