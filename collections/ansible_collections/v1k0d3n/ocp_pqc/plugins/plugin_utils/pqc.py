# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-compliance
# Apache License 2.0 (see LICENSE)
"""Assessment engine: turns raw cluster reads into facts, facts into findings.

Pure Python, no Ansible imports, so it is unit-tested directly (tests/unit).
Compatible with Python 3.9+ (Ansible execution environments vary).

Rules every function here follows:
  * Fail closed. Evidence that could not be read is an ERROR finding, never a
    PASS. A missing value is None, never a guessed default.
  * Never keep secrets. build_facts() extracts named fields only; raw objects
    (rendered MachineConfigs carry the cluster pull secret) are not returned.
  * No compliance verdicts. Findings carry evidence and control mappings; the
    assessor decides.
"""
from __future__ import annotations

import base64
import binascii
import datetime as _dt
import fnmatch
import gzip
import hashlib
import json
import re
from urllib.parse import unquote_to_bytes

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

STATUSES = ("FAIL", "ERROR", "MANUAL", "RISK_ACCEPTED", "PASS", "NOT_APPLICABLE")
OPEN_STATUSES = ("FAIL", "ERROR", "MANUAL")
SEVERITIES = ("critical", "high", "medium", "low", "info")

TLS_LEVEL = {"VersionTLS10": 10, "VersionTLS11": 11, "VersionTLS12": 12, "VersionTLS13": 13}
TLS_LABEL = {10: "TLS 1.0", 11: "TLS 1.1", 12: "TLS 1.2", 13: "TLS 1.3"}

ML_KEM_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
ML_KEM_1024_GROUPS = ("SecP384r1MLKEM1024",)
PURE_ML_KEM_GROUPS = ("MLKEM512", "MLKEM768", "MLKEM1024")
MEASURED_LEVELS = {"TLSv1.0": 10, "TLSv1.1": 11, "TLSv1.2": 12, "TLSv1.3": 13}

# FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) signature OIDs.
PQ_SIGNATURE_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
for _i, _n in enumerate(
    ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
     "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
     "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"]):
    PQ_SIGNATURE_OIDS["2.16.840.1.101.3.4.3.%d" % (20 + _i)] = _n

MAX_CERTS_PER_BUNDLE = 200
SELECTOR_LABEL_PREFIX = "pools.operator.machineconfiguration.openshift.io/"
CURRENT_CONFIG_ANNOTATION = "machineconfiguration.openshift.io/currentConfig"


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def _get(obj, *path, default=None):
    cur = obj
    for key in path:
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return default
    return cur


def _parse_ts(value):
    """Parse an ISO-8601 timestamp (with Z or offset) to aware UTC datetime."""
    if isinstance(value, _dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = _dt.datetime.strptime(text, "%Y-%m-%d")
        except ValueError:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=_dt.timezone.utc)


def parse_version(version):
    """'4.22.25' -> (4, 22). Unknown -> (None, None)."""
    match = re.match(r"^(\d+)\.(\d+)", str(version or ""))
    if not match:
        return None, None
    return int(match.group(1)), int(match.group(2))


def tls_level(value):
    return TLS_LEVEL.get(value) if value else None


def decode_ignition_source(source, compression=None):
    """Decode an Ignition file 'data:' URL. Returns bytes, or raises ValueError."""
    if not isinstance(source, str) or not source.startswith("data:"):
        raise ValueError("not a data URL")
    header, sep, payload = source.partition(",")
    if not sep:
        raise ValueError("malformed data URL")
    if header.endswith(";base64"):
        try:
            data = base64.b64decode(payload, validate=False)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("bad base64: %s" % exc)
    else:
        data = unquote_to_bytes(payload)
    if compression == "gzip":
        try:
            data = gzip.decompress(data)
        except OSError as exc:
            raise ValueError("bad gzip: %s" % exc)
    elif compression not in (None, ""):
        raise ValueError("unsupported compression: %s" % compression)
    return data


# --------------------------------------------------------------------------
# Cipher classification (known weaknesses)
# --------------------------------------------------------------------------

def classify_cipher(name):
    """Return the vulnerability ids that apply to one cipher suite name.

    Handles both OpenSSL names (IngressController status) and IANA names
    (operator observedConfig, kubelet). TLS 1.3 suites return [].
    """
    n = (name or "").upper()
    if not n or n in ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
                      "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_CCM_SHA256"):
        return []
    vulns = []
    if "3DES" in n or "DES-CBC3" in n or "DES_EDE" in n:
        vulns.append("SWEET32")
    aead = "GCM" in n or "CHACHA20" in n or "CCM" in n
    if not aead:
        vulns.append("CBC_PADDING_ORACLE")
    if n.endswith("-SHA") or n.endswith("_SHA"):
        vulns.append("SHA1_MAC")
    if n.startswith("TLS_"):
        kex = n[4:].split("_WITH_")[0]
    else:  # OpenSSL name: the key exchange is the leading token, if any
        m = re.match(r"^(ECDHE|DHE|EDH|ADH|AECDH|ECDH|DH|PSK|RSA-PSK|DHE-PSK|ECDHE-PSK|SRP)-", n)
        kex = m.group(1).replace("-", "_") if m else "RSA"
    if "ANON" in kex or kex in ("ADH", "AECDH"):
        vulns.append("ANONYMOUS_KEX")
    elif kex == "RSA":
        vulns.append("STATIC_RSA_KEX")
    elif kex not in ("ECDHE_RSA", "ECDHE_ECDSA", "DHE_RSA", "DHE_DSS", "ECDHE", "DHE", "EDH"):
        vulns.append("STATIC_KEX")  # static (EC)DH, PSK, SRP: no forward secrecy
    return vulns


def weak_ciphers(ciphers):
    out = []
    for cipher in ciphers or []:
        vulns = classify_cipher(cipher)
        if vulns:
            out.append({"cipher": cipher, "vulnerabilities": vulns})
    return out


# --------------------------------------------------------------------------
# Profiles
# --------------------------------------------------------------------------

def platform_major_key(major, platform):
    """Pick the platform data key for a major version; None if unsupported."""
    if major is None:
        return None
    key = str(major)
    return key if key in platform.get("tls_profiles", {}) else None


def default_profile(major, platform):
    key = platform_major_key(major, platform)
    return platform.get("default_profile", {}).get(key) if key else None


def resolve_profile(spec, major, platform):
    """Resolve a tlsSecurityProfile spec to {type,min,ciphers,groups,source}.

    spec None/empty -> None (caller decides what it inherits).
    Returns None for fields that cannot be known (unknown major for a named
    profile): never guesses.
    """
    if not spec or not spec.get("type"):
        return None
    ptype = spec["type"]
    if ptype == "Custom":
        custom = spec.get("custom") or {}
        return {
            "type": "Custom",
            "min": custom.get("minTLSVersion"),
            "ciphers": list(custom.get("ciphers") or []),
            "groups": list(custom.get("groups") or []) or None,
        }
    key = platform_major_key(major, platform)
    profile = _get(platform, "tls_profiles", key, ptype) if key else None
    if not profile:
        return {"type": ptype, "min": None, "ciphers": None, "groups": None}
    return {
        "type": ptype,
        "min": profile.get("min"),
        "ciphers": list(profile.get("ciphers") or []),
        "groups": list(profile.get("groups") or []) or None,
    }


# --------------------------------------------------------------------------
# Certificates
# --------------------------------------------------------------------------

def parse_cert_bundle(pem_text, source):
    """Parse a PEM bundle into certificate summaries. Public material only."""
    try:
        from cryptography import x509
    except ImportError:  # pragma: no cover - environment problem
        return {"source": source, "error": "python 'cryptography' is not installed", "certs": []}

    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem_text or "", re.S)
    certs, errors = [], []
    other = len(re.findall(r"-----BEGIN (?!CERTIFICATE-----)[A-Z ]+-----", pem_text or ""))
    if other:
        errors.append("%d PEM block(s) of another type were not assessed" % other)
    if not blocks:
        errors.append("no certificates found")
    from cryptography.hazmat.primitives.serialization import Encoding
    _DER = Encoding.DER
    for block in blocks[:MAX_CERTS_PER_BUNDLE]:
        try:
            cert = x509.load_pem_x509_certificate(block.encode("ascii"))
        except Exception as exc:  # malformed block: report, do not hide
            errors.append("unparseable certificate: %s" % exc)
            continue
        sig_oid = cert.signature_algorithm_oid.dotted_string
        sig_name = PQ_SIGNATURE_OIDS.get(sig_oid) or getattr(
            cert.signature_algorithm_oid, "_name", None) or sig_oid
        try:
            sig_hash = cert.signature_hash_algorithm.name.lower() if cert.signature_hash_algorithm else None
        except Exception:  # unsupported or PQ algorithm: no separate hash
            sig_hash = None
        key_type, key_size = "unknown", None
        try:
            key_type, key_size = _classify_key(cert.public_key())
        except Exception:
            oid = getattr(cert, "public_key_algorithm_oid", None)
            key_type = PQ_SIGNATURE_OIDS.get(getattr(oid, "dotted_string", ""), "unsupported")
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            is_ca = bool(bc.ca)
        except Exception:
            is_ca = False
        not_after = getattr(cert, "not_valid_after_utc", None)
        if not_after is None:
            not_after = cert.not_valid_after.replace(tzinfo=_dt.timezone.utc)
        not_before = getattr(cert, "not_valid_before_utc", None)
        if not_before is None:
            not_before = cert.not_valid_before.replace(tzinfo=_dt.timezone.utc)
        certs.append({
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial": format(cert.serial_number, "x")[-16:],
            "serial_number": format(cert.serial_number, "x"),
            "sha256": hashlib.sha256(cert.public_bytes(_DER)).hexdigest(),
            "not_before": not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "signature_algorithm": sig_name,
            "signature_hash": sig_hash,
            "signature_oid": sig_oid,
            "key_type": key_type,
            "key_size": key_size,
            "is_ca": is_ca,
            "post_quantum": sig_oid in PQ_SIGNATURE_OIDS,
        })
    if len(blocks) > MAX_CERTS_PER_BUNDLE:
        errors.append("bundle has %d certificates; only the first %d were assessed"
                      % (len(blocks), MAX_CERTS_PER_BUNDLE))
    return {"source": source, "error": "; ".join(errors) or None, "certs": certs}


def _der_spki_oid(der):
    """Algorithm OID of a DER SubjectPublicKeyInfo, without a full ASN.1 parser.

    Used only when the cryptography library cannot load the key (for example
    ML-DSA on older versions), so a post-quantum key is still recognized.
    """
    def header(buf, pos):
        tag, length = buf[pos], buf[pos + 1]
        pos += 2
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(buf[pos:pos + n], "big")
            pos += n
        return tag, length, pos

    tag, _len, pos = header(der, 0)       # SubjectPublicKeyInfo SEQUENCE
    tag2, _len, pos = header(der, pos)    # AlgorithmIdentifier SEQUENCE
    tag3, olen, pos = header(der, pos)    # OBJECT IDENTIFIER
    if (tag, tag2, tag3) != (0x30, 0x30, 0x06):
        raise ValueError("not a SubjectPublicKeyInfo")
    body = der[pos:pos + olen]
    arcs = [body[0] // 40, body[0] % 40]
    value = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    return ".".join(str(a) for a in arcs)


def _classify_key(key):
    """(key_type, key_size) for a cryptography public key object."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC-%s" % key.curve.name, key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if type(key).__name__.endswith("DSAPublicKey") and hasattr(key, "key_size"):
        return "DSA", key.key_size  # no dsa import: deprecated module
    return "unsupported", None


def parse_public_key_pem(pem_text):
    """Classify one PEM public key. Returns {key_type, key_size, post_quantum, error}."""
    out = {"key_type": "unknown", "key_size": None, "post_quantum": False, "sha256": None, "error": None}
    match = re.search(r"-----BEGIN PUBLIC KEY-----(.+?)-----END PUBLIC KEY-----", pem_text or "", re.S)
    if not match:
        out["error"] = "no PEM public key found"
        return out
    try:
        der = base64.b64decode("".join(match.group(1).split()))
    except (binascii.Error, ValueError) as exc:
        out["error"] = "bad base64: %s" % exc
        return out
    out["sha256"] = hashlib.sha256(der).hexdigest()
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        out["key_type"], out["key_size"] = _classify_key(load_der_public_key(der))
    except ImportError:  # pragma: no cover - environment problem
        out["error"] = "python 'cryptography' is not installed"
        return out
    except Exception:
        try:
            oid = _der_spki_oid(der)
        except (ValueError, IndexError):
            out["error"] = "unparseable public key"
            return out
        out["key_type"] = PQ_SIGNATURE_OIDS.get(oid, "unsupported (%s)" % oid)
    out["post_quantum"] = out["key_type"] in PQ_SIGNATURE_OIDS.values()
    if out["key_type"].startswith("unsupported"):
        out["error"] = "key type not recognized: %s" % out["key_type"]
    return out


SSH_KEY_TYPES = re.compile(r"^(ssh-|ecdsa-|sk-|rsa-sha2-)|@openssh\.com$")
SSH_ECDSA_BITS = {"nistp256": 256, "nistp384": 384, "nistp521": 521}


def _ssh_string(blob, pos):
    if pos + 4 > len(blob):
        raise ValueError("truncated key")
    n = int.from_bytes(blob[pos:pos + 4], "big")
    if pos + 4 + n > len(blob):
        raise ValueError("truncated key")
    return blob[pos + 4:pos + 4 + n], pos + 4 + n


def parse_ssh_pubkey(line):
    """Classify one OpenSSH public key line (authorized_keys format).

    Returns {type, bits, fingerprint, post_quantum, error}. Options and the
    comment are dropped: comments often hold a person's email address.
    """
    tokens = (line or "").split()
    idx = next((i for i, tok in enumerate(tokens[:-1]) if SSH_KEY_TYPES.search(tok)), None)
    if idx is None:
        return {"type": "unknown", "bits": None, "fingerprint": None, "post_quantum": False,
                "error": "no key type found"}
    ktype = tokens[idx]
    out = {"type": ktype, "bits": None, "fingerprint": None,
           "post_quantum": bool(re.search(r"ml-?dsa|slh-?dsa|mlkem", ktype, re.I)), "error": None}
    try:
        blob = base64.b64decode(tokens[idx + 1], validate=True)
    except (binascii.Error, ValueError):
        out["error"] = "bad base64 key data"
        return out
    out["fingerprint"] = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    try:
        name, pos = _ssh_string(blob, 0)
        if name.decode("ascii", "replace") != ktype:
            raise ValueError("key data says %s" % name.decode("ascii", "replace"))
        base = ktype.replace("-cert-v01@openssh.com", "")
        if ktype.endswith("-cert-v01@openssh.com"):
            _skip, pos = _ssh_string(blob, pos)  # nonce
        if base == "ssh-rsa":
            _skip, pos = _ssh_string(blob, pos)  # e
            n, pos = _ssh_string(blob, pos)
            out["bits"] = int.from_bytes(n, "big").bit_length()
        elif base == "ssh-dss":
            p, pos = _ssh_string(blob, pos)
            out["bits"] = int.from_bytes(p, "big").bit_length()
        elif base.startswith("ecdsa-sha2-") or base.startswith("sk-ecdsa-sha2-"):
            curve, pos = _ssh_string(blob, pos)
            out["bits"] = SSH_ECDSA_BITS.get(curve.decode("ascii", "replace"))
        elif base in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
            out["bits"] = 256
        elif base == "ssh-ed448":
            out["bits"] = 456
        elif not out["post_quantum"]:
            out["error"] = "key type not recognized"
    except ValueError as exc:
        out["error"] = str(exc)
    return out


def _sshd_directives(text):
    """KexAlgorithms and HostKeyAlgorithms from an sshd config fragment (first value wins)."""
    found = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in ("kexalgorithms", "hostkeyalgorithms") \
                and parts[0].lower() not in found:
            found[parts[0].lower()] = parts[1].strip()
    return found


def _ssh_from_rendered(mc):
    """SSH evidence from a rendered MachineConfig: key types, crypto-policy, sshd overrides."""
    keys = []
    for user in _get(mc, "spec", "config", "passwd", "users", default=[]) or []:
        for line in user.get("sshAuthorizedKeys") or []:
            entry = parse_ssh_pubkey(line)
            entry["user"] = user.get("name") or "?"
            keys.append(entry)
    policy, overrides, errors = None, {}, []
    for entry in _get(mc, "spec", "config", "storage", "files", default=[]) or []:
        path = entry.get("path") or ""
        if path != "/etc/crypto-policies/config" and not (
                path.startswith("/etc/ssh/sshd_config") and "/etc/ssh/sshd_config" in path):
            continue
        try:
            text = decode_ignition_source(_get(entry, "contents", "source"),
                                          _get(entry, "contents", "compression")).decode("utf-8", "replace")
        except ValueError as exc:
            errors.append("%s: %s" % (path, exc))
            continue
        if path == "/etc/crypto-policies/config":
            policy = next((ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")), None)
        else:
            directives = _sshd_directives(text)
            if directives:
                overrides[path] = directives
    return {"authorized_keys": keys, "crypto_policy": policy, "sshd_overrides": overrides,
            "error": "; ".join(errors) or None}


def _image_policy(obj, namespace=None):
    """Signature trust roots of one ClusterImagePolicy or ImagePolicy. Public material only."""
    root = _get(obj, "spec", "policy", "rootOfTrust", default={}) or {}
    ptype = root.get("policyType")
    keys = []

    def add(role, data, kind):
        if not data:
            return
        try:
            text = base64.b64decode(data).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            keys.append({"role": role, "key_type": "unknown", "key_size": None, "post_quantum": False,
                         "error": "bad base64"})
            return
        if kind == "key":
            keys.append(dict(parse_public_key_pem(text), role=role))
            return
        bundle = parse_cert_bundle(text, role)
        for crt in bundle["certs"]:
            keys.append({"role": "%s %s" % (role, crt["subject"]), "key_type": crt["key_type"],
                         "key_size": crt["key_size"], "post_quantum": crt["post_quantum"],
                         "cert_sha256": crt["sha256"],
                         "signature_algorithm": crt["signature_algorithm"], "error": None})
        if bundle["error"]:
            keys.append({"role": role, "key_type": "unknown", "key_size": None, "post_quantum": False,
                         "error": bundle["error"]})

    if ptype == "PublicKey":
        add("keyData", _get(root, "publicKey", "keyData"), "key")
        add("rekorKeyData", _get(root, "publicKey", "rekorKeyData"), "key")
    elif ptype == "FulcioCAWithRekor":
        add("fulcioCAData", _get(root, "fulcioCAWithRekor", "fulcioCAData"), "certs")
        add("rekorKeyData", _get(root, "fulcioCAWithRekor", "rekorKeyData"), "key")
    elif ptype == "PKI":
        add("caRootsData", _get(root, "pki", "caRootsData"), "certs")
        add("caIntermediatesData", _get(root, "pki", "caIntermediatesData"), "certs")
    name = _get(obj, "metadata", "name")
    return {"name": "%s/%s" % (namespace, name) if namespace else name,
            "scope": "namespace" if namespace else "cluster",
            "policy_type": ptype, "scopes": list(_get(obj, "spec", "scopes", default=[]) or []),
            "keys": keys,
            "error": None if keys else "policy type %s: no trust root read" % (ptype or "unset")}


# --------------------------------------------------------------------------
# Raw reads -> facts
# --------------------------------------------------------------------------

def read_error(msg):
    """One line from a failed read: status, reason and the API's own message.

    kubernetes.core puts response headers (audit IDs, flow-schema UIDs) and a
    Python traceback (local file paths) into msg. None of that belongs in a
    report.
    """
    text = str(msg or "")
    status = re.match(r"\s*Exception '?(\d{3})", text)
    reason = re.search(r"^Reason: (.+)$", text, re.M)
    body = re.search(r'"message":\s*"((?:[^"\\]|\\.)*)"', text)
    if status or body:
        parts = [p for p in ((status.group(1) if status else ""),
                             (reason.group(1).strip() if reason else "")) if p]
        head = " ".join(parts) or "API error"
        detail = body.group(1).replace('\\"', '"') if body else ""
        return (head + (": " + detail if detail else ""))[:300]
    first = text.strip().splitlines()[0] if text.strip() else "read failed"
    first = re.sub(r"(/[^\s'\":]+)+", "<path>", first)
    return first[:300]


def _rollout(obj):
    """Why the running pods may not match observedConfig yet, or None."""
    status = (obj or {}).get("status") or {}
    reasons = sorted(c.get("type") for c in status.get("conditions") or []
                     if str(c.get("type", "")).endswith("Progressing") and c.get("status") == "True")
    latest = status.get("latestAvailableRevision")
    behind = [n.get("nodeName") or "?" for n in status.get("nodeStatuses") or []
              if (latest is not None and n.get("currentRevision") != latest)
              or n.get("targetRevision") not in (None, 0, n.get("currentRevision"))]
    out = []
    if reasons:
        out.append("%s True" % ", ".join(reasons))
    if behind:
        out.append("node(s) %s not at revision %s" % (", ".join(behind), latest))
    return "rollout in progress (%s)" % "; ".join(out) if out else None


def _source(raw, sid):
    """Normalize one registered k8s_info result. Returns (ok, error, items)."""
    res = raw.get(sid)
    if res is None:
        return False, "not collected", []
    # The discover role registers reads with failed_when: false, which forces
    # "failed" to False even when the API returned 403 or timed out. A
    # successful k8s_info result always carries "resources"; anything without
    # it is a failed read, never an empty list.
    if res.get("failed") or res.get("skipped") or not isinstance(res.get("resources"), list):
        msg = res.get("msg") or res.get("error") or "read failed (no resources returned)"
        return False, read_error(msg), []
    if res.get("api_found") is False:
        return False, "API not found on this cluster", []
    return True, None, list(res["resources"])


def _single(raw, sid, sources, required=True):
    ok, err, items = _source(raw, sid)
    if ok and not items and required:
        ok, err = False, "object not found"
    sources[sid] = {"ok": ok, "error": err}
    return items[0] if ok and items else None


def _list(raw, sid, sources):
    ok, err, items = _source(raw, sid)
    sources[sid] = {"ok": ok, "error": err}
    return items if ok else None


def _serving(obj, *path):
    info = _get(obj, *path)
    if not isinstance(info, dict) or not info.get("minTLSVersion"):
        return None
    return {"min": info.get("minTLSVersion"), "ciphers": list(info.get("cipherSuites") or []) or None}


def _kubelet_from_rendered(mc):
    """Effective kubelet TLS from a rendered MachineConfig. Raises ValueError."""
    files = _get(mc, "spec", "config", "storage", "files", default=[]) or []
    for entry in files:
        if entry.get("path") != "/etc/kubernetes/kubelet.conf":
            continue
        data = decode_ignition_source(_get(entry, "contents", "source"),
                                      _get(entry, "contents", "compression"))
        text = data.decode("utf-8", "replace")
        try:
            conf = json.loads(text)
        except ValueError:
            conf = _yaml_load(text)
        if not isinstance(conf, dict):
            raise ValueError("kubelet.conf is not a mapping")
        return {"min": conf.get("tlsMinVersion"), "ciphers": list(conf.get("tlsCipherSuites") or []) or None}
    raise ValueError("rendered config has no /etc/kubernetes/kubelet.conf")


def _yaml_load(text):
    import yaml  # PyYAML ships with ansible-core
    return yaml.safe_load(text)


def build_facts(raw, bundles=None, collected_at=None):
    """Build the assessment facts from registered k8s_info results.

    raw:     {source_id: k8s_info result}; rendered MachineConfigs are under
             'rendered_mc:<name>'.
    bundles: [{"source": "ns/name", "key": "ca-bundle.crt"}] certificate
             bundles that were requested (configmaps under 'cm:<ns>/<name>').
    """
    sources = {}
    facts = {"collected_at": collected_at, "sources": sources}

    cv = _single(raw, "clusterversion", sources)
    version = updating_to = None
    if cv:
        history = _get(cv, "status", "history", default=[]) or []
        for hist in history:
            if hist.get("state") == "Completed":
                version = hist.get("version")
                break
        version = version or _get(cv, "status", "desired", "version")
        # history[0] is the newest entry; anything but Completed is an update in progress.
        if history and history[0].get("state") != "Completed":
            updating_to = history[0].get("version") or "unknown"
    major, minor = parse_version(version)
    infra = _single(raw, "infrastructure", sources)
    facts["cluster"] = {
        "version": version,
        "updating_to": updating_to,
        "major": major,
        "minor": minor,
        "channel": _get(cv, "spec", "channel"),
        "cluster_id": _get(cv, "spec", "clusterID"),
        "infrastructure_name": _get(infra, "status", "infrastructureName"),
        "platform": _get(infra, "status", "platformStatus", "type") or _get(infra, "status", "platform"),
        "control_plane_topology": _get(infra, "status", "controlPlaneTopology"),
    } if cv else None
    if facts["cluster"] and infra is None:
        facts["cluster"]["control_plane_topology"] = None

    api = _single(raw, "apiserver", sources)
    facts["apiserver"] = {
        "tls_profile": _get(api, "spec", "tlsSecurityProfile"),
        "tls_adherence": _get(api, "spec", "tlsAdherence"),
        "encryption_type": _get(api, "spec", "encryption", "type"),
    } if api else None

    fg = _single(raw, "featuregate", sources)
    # status.featureGates keeps one block per version the cluster has run; only
    # the block for the running version applies.
    block = next((b for b in _get(fg, "status", "featureGates", default=[]) or []
                  if version and b.get("version") == version), None) if fg else None
    if fg and block is None:
        sources["featuregate"] = {"ok": False, "error": "no feature gate status for version %s" % version}
    if block is not None:
        enabled = {g.get("name") for g in block.get("enabled") or []}
        disabled = {g.get("name") for g in block.get("disabled") or []}
        facts["featuregates"] = {
            "feature_set": _get(fg, "spec", "featureSet") or "Default",
            "enabled": sorted(n for n in enabled if n),
            "disabled": sorted(n for n in disabled if n),
        }
    else:
        facts["featuregates"] = None

    ics = _list(raw, "ingresscontrollers", sources)
    facts["ingresscontrollers"] = None if ics is None else [{
        "name": _get(ic, "metadata", "name"),
        "spec_profile": _get(ic, "spec", "tlsSecurityProfile"),
        "domain": _get(ic, "status", "domain"),
        "observed": ({"min": _get(ic, "status", "tlsProfile", "minTLSVersion"),
                      "ciphers": list(_get(ic, "status", "tlsProfile", "ciphers", default=[]) or []) or None}
                     if _get(ic, "status", "tlsProfile", "minTLSVersion") else None),
    } for ic in ics]

    kcs = _list(raw, "kubeletconfigs", sources)
    facts["kubeletconfigs"] = None if kcs is None else [{
        "name": _get(kc, "metadata", "name"),
        "profile": _get(kc, "spec", "tlsSecurityProfile"),
        "selector": _get(kc, "spec", "machineConfigPoolSelector", "matchLabels", default={}) or {},
        "expressions": _get(kc, "spec", "machineConfigPoolSelector", "matchExpressions", default=[]) or [],
    } for kc in kcs]

    pools = _list(raw, "machineconfigpools", sources)
    if pools is None:
        facts["pools"] = None
    else:
        facts["pools"] = []
        for pool in pools:
            name = _get(pool, "metadata", "name")
            labels = _get(pool, "metadata", "labels", default={}) or {}
            running = _get(pool, "status", "configuration", "name")
            target = _get(pool, "spec", "configuration", "name")
            entry = {
                "name": name,
                "labels": labels,
                "machine_count": _get(pool, "status", "machineCount"),
                "updated_count": _get(pool, "status", "updatedMachineCount"),
                "rendered_running": running,
                "rendered_target": target,
                "has_selector_label": (SELECTOR_LABEL_PREFIX + str(name)) in labels,
                "built_in": "machineconfiguration.openshift.io/mco-built-in" in labels,
                "fips": None,
                "kubelet": None,
                "ssh": None,
                "error": None,
            }
            sid = "rendered_mc:%s" % running if running else None
            if not sid:
                entry["error"] = "pool has no running rendered config"
            else:
                mc = _single(raw, sid, sources)
                if mc is None:
                    entry["error"] = sources[sid]["error"]
                else:
                    fips = _get(mc, "spec", "fips")
                    entry["fips"] = fips if isinstance(fips, bool) else None
                    try:
                        entry["kubelet"] = _kubelet_from_rendered(mc)
                    except ValueError as exc:
                        entry["error"] = "kubelet.conf: %s" % exc
                    entry["ssh"] = _ssh_from_rendered(mc)
            facts["pools"].append(entry)

    nodes = _list(raw, "nodes", sources)
    facts["nodes"] = None if nodes is None else [{
        "name": _get(n, "metadata", "name"),
        "roles": sorted(k.split("/", 1)[1] for k in (_get(n, "metadata", "labels", default={}) or {})
                        if k.startswith("node-role.kubernetes.io/")),
        "current_config": _get(n, "metadata", "annotations", CURRENT_CONFIG_ANNOTATION),
    } for n in nodes]

    cos = _list(raw, "clusteroperators", sources)
    if cos is None:
        facts["clusteroperators"] = None
    else:
        facts["clusteroperators"] = []
        for co in cos:
            conds = {c.get("type"): c.get("status") for c in _get(co, "status", "conditions", default=[]) or []}
            facts["clusteroperators"].append({
                "name": _get(co, "metadata", "name"),
                "available": conds.get("Available"),
                "progressing": conds.get("Progressing"),
                "degraded": conds.get("Degraded"),
            })

    cp = {}
    for comp, sid, path in (
        ("kube-apiserver", "op_kubeapiserver", ("spec", "observedConfig", "servingInfo")),
        ("openshift-apiserver", "op_openshiftapiserver", ("spec", "observedConfig", "servingInfo")),
        ("etcd", "op_etcd", ("spec", "observedConfig", "servingInfo")),
        ("kube-controller-manager", "op_kubecontrollermanager", ("spec", "observedConfig", "servingInfo")),
        ("kube-scheduler", "op_kubescheduler", ("spec", "observedConfig", "servingInfo")),
        ("oauth-server", "op_authentication", ("spec", "observedConfig", "oauthServer", "servingInfo")),
    ):
        obj = _single(raw, sid, sources)
        if obj is None:
            cp[comp] = {"observed": None, "error": sources[sid]["error"]}
            continue
        observed = _serving(obj, *path)
        cp[comp] = {"observed": observed,
                    "error": None if observed else "operator has not published servingInfo",
                    "overrides": bool(_get(obj, "spec", "unsupportedConfigOverrides")),
                    "rollout": _rollout(obj)}
    auth = _single(raw, "op_authentication", sources)
    if auth is not None:
        args = _get(auth, "spec", "observedConfig", "oauthAPIServer", "apiServerArguments", default={}) or {}
        mins = args.get("tls-min-version")
        mins = mins[0] if isinstance(mins, list) and mins else mins
        cp["oauth-apiserver"] = {
            "observed": {"min": mins, "ciphers": list(args.get("tls-cipher-suites") or []) or None} if mins else None,
            "error": None if mins else "operator has not published tls-min-version",
            "overrides": bool(_get(auth, "spec", "unsupportedConfigOverrides")),
            "rollout": _rollout(auth),
        }
    else:
        cp["oauth-apiserver"] = {"observed": None, "error": sources["op_authentication"]["error"]}
    facts["control_plane"] = cp

    # etcd encryption progress: each API server operator reports an Encrypted
    # condition (reason EncryptionCompleted when all its resources are done).
    enc = {}
    for name, sid in (("kube-apiserver", "op_kubeapiserver"), ("openshift-apiserver", "op_openshiftapiserver"),
                      ("oauth-apiserver", "op_authentication")):
        obj = _single(raw, sid, sources)
        if obj is None:
            enc[name] = None
            continue
        cond = next((c for c in _get(obj, "status", "conditions", default=[]) or [] if c.get("type") == "Encrypted"),
                    None)
        enc[name] = {"status": cond.get("status"), "reason": cond.get("reason"),
                     "message": (cond.get("message") or "")[:300]} if cond else {"status": None, "reason": None}
    facts["encryption_status"] = enc

    net = _single(raw, "network", sources) if "network" in raw else None
    if net is not None:
        ovn = _get(net, "spec", "defaultNetwork", "ovnKubernetesConfig", default={}) or {}
        ipsec = ovn.get("ipsecConfig")
        # Before 4.15 an empty ipsecConfig object meant IPsec on (Full).
        mode = (ipsec.get("mode") or "Full") if isinstance(ipsec, dict) else "Disabled"
        facts["network"] = {"type": _get(net, "spec", "defaultNetwork", "type"), "ipsec_mode": mode}
    else:
        facts["network"] = None

    facts["image_policies"] = None
    if "clusterimagepolicies" in raw or "imagepolicies" in raw:
        policies, errors = [], []
        for sid, namespaced in (("clusterimagepolicies", False), ("imagepolicies", True)):
            if (raw.get(sid) or {}).get("api_found") is False:  # API added in 4.20; older releases lack it
                sources[sid] = {"ok": True, "error": None}
                continue
            items = _list(raw, sid, sources) if sid in raw else []
            if items is None:
                errors.append("%s: %s" % (sid, sources[sid]["error"]))
                continue
            for obj in items:
                policies.append(_image_policy(obj, _get(obj, "metadata", "namespace") if namespaced else None))
        facts["image_policies"] = {"policies": policies, "error": "; ".join(errors) or None}

    facts["certificates"] = []
    seen = [b["source"] for b in bundles or []]
    for bundle in bundles or []:
        src = bundle["source"]
        name = src if seen.count(src) == 1 else "%s/%s" % (src, bundle.get("key", "ca-bundle.crt"))
        cm = _single(raw, "cm:%s" % src, sources)
        if cm is None:
            facts["certificates"].append({"source": name, "error": sources["cm:%s" % src]["error"], "certs": []})
            continue
        if bundle.get("key") == "*":  # every key is its own bundle (image registry CAs)
            data = _get(cm, "data", default={}) or {}
            if not data:
                facts["certificates"].append({"source": src, "error": "ConfigMap has no data", "certs": []})
            for key in sorted(data):
                facts["certificates"].append(parse_cert_bundle(data[key], "%s/%s" % (src, key)))
            continue
        pem = _get(cm, "data", bundle.get("key", "ca-bundle.crt"))
        if not pem:
            facts["certificates"].append({"source": name, "error": "key %s missing" % bundle.get("key"), "certs": []})
            continue
        facts["certificates"].append(parse_cert_bundle(pem, name))
    return facts


# --------------------------------------------------------------------------
# Surfaces: one effective TLS view per serving component
# --------------------------------------------------------------------------

def surfaces(facts, platform):
    """Every TLS serving surface with its effective settings.

    Each: {surface, kind, subject, min, ciphers, groups, basis, error, note}
    basis = what the evidence is (observed by operator, rendered config,
    resolved from spec).
    """
    out = []
    cluster = facts.get("cluster") or {}
    major = cluster.get("major")
    api = facts.get("apiserver")
    api_profile = resolve_profile((api or {}).get("tls_profile"), major, platform) if api else None
    platform_default = default_profile(major, platform)
    if api is None:
        inherited, inherit_note = None, "APIServer profile unreadable"
    elif api_profile:
        inherited, inherit_note = api_profile, "inherits the APIServer profile (%s)" % api_profile["type"]
    elif platform_default:
        inherited = resolve_profile({"type": platform_default}, major, platform)
        inherit_note = "APIServer profile unset; platform default for OpenShift %s is %s" % (major, platform_default)
    else:
        inherited, inherit_note = None, "APIServer profile unset and platform default unknown for this version"
    groups_default = (inherited or {}).get("groups")

    for comp, entry in sorted((facts.get("control_plane") or {}).items()):
        obs = entry.get("observed")
        out.append({
            "surface": comp, "kind": "control-plane", "subject": comp,
            "min": obs.get("min") if obs else None,
            "ciphers": obs.get("ciphers") if obs else None,
            "groups": groups_default,
            "basis": "operator observedConfig" if obs else None,
            "error": entry.get("error") if not obs else None,
            "note": inherit_note,
            "manual_reason": "; ".join(x for x in (
                ("the operator has spec.unsupportedConfigOverrides set, which can change the "
                 "running TLS settings without changing observedConfig") if entry.get("overrides") else None,
                ("%s: running pods may not use observedConfig yet" % entry["rollout"]) if entry.get("rollout") else None,
            ) if x) or None,
        })

    ics = facts.get("ingresscontrollers")
    if ics is None:
        out.append({"surface": "ingress", "kind": "ingress", "subject": "ingresscontrollers",
                    "min": None, "ciphers": None, "groups": None, "basis": None,
                    "error": facts["sources"].get("ingresscontrollers", {}).get("error"), "note": None})
    if ics == []:
        out.append({"surface": "ingress", "kind": "ingress", "subject": "ingresscontrollers",
                    "min": None, "ciphers": None, "groups": None, "basis": None,
                    "error": "no IngressControllers found", "note": None})
    for ic in ics or []:
        own = resolve_profile(ic.get("spec_profile"), major, platform)
        expected = own or inherited
        obs = ic.get("observed")
        note = ("own profile %s" % own["type"]) if own else inherit_note
        if obs:
            out.append({"surface": "ingress/%s" % ic["name"], "kind": "ingress", "subject": ic["name"],
                        "min": obs["min"], "ciphers": obs["ciphers"],
                        "groups": (expected or {}).get("groups"),
                        "basis": "IngressController status.tlsProfile", "error": None, "note": note})
        else:
            # The ingress operator converts a TLS 1.0 minimum to TLS 1.1 (deployment.go).
            exp_min = (expected or {}).get("min")
            exp_min = "VersionTLS11" if exp_min == "VersionTLS10" else exp_min
            out.append({"surface": "ingress/%s" % ic["name"], "kind": "ingress", "subject": ic["name"],
                        "min": exp_min, "ciphers": (expected or {}).get("ciphers"),
                        "groups": (expected or {}).get("groups"),
                        "basis": "resolved from spec (operator status not published)" if expected else None,
                        "error": None if expected else "cannot resolve the ingress profile",
                        "note": note,
                        "manual_reason": "the ingress operator has not published status.tlsProfile; the settings "
                                         "were inferred from the spec, not observed"})

    pools = facts.get("pools")
    if pools is None:
        out.append({"surface": "kubelet", "kind": "kubelet", "subject": "machineconfigpools",
                    "min": None, "ciphers": None, "groups": None, "basis": None,
                    "error": facts["sources"].get("machineconfigpools", {}).get("error"), "note": None})
    if pools == []:
        out.append({"surface": "kubelet", "kind": "kubelet", "subject": "machineconfigpools",
                    "min": None, "ciphers": None, "groups": None, "basis": None,
                    "error": "no MachineConfigPools found (hosted control planes are not supported)", "note": None})
    kcs = facts.get("kubeletconfigs") or []
    running_configs = {p.get("rendered_running") for p in pools or []}
    for pool in pools or []:
        kc_profile = None
        for kc in kcs:
            if _selector_matches(kc.get("selector") or {}, kc.get("expressions") or [], pool.get("labels") or {}):
                kc_profile = resolve_profile(kc.get("profile"), major, platform) or kc_profile
        note = ("KubeletConfig profile %s" % kc_profile["type"]) if kc_profile else inherit_note
        updating = []
        if pool.get("rendered_target") and pool.get("rendered_target") != pool.get("rendered_running"):
            updating.append("pool is updating from %s to %s" % (pool.get("rendered_running"), pool["rendered_target"]))
        if pool.get("machine_count") is None or pool.get("updated_count") is None:
            updating.append("pool status does not report machine counts")
        elif pool["updated_count"] != pool["machine_count"]:
            updating.append("%s of %s machines updated" % (pool["updated_count"], pool["machine_count"]))
        if facts.get("nodes") is None:
            updating.append("node list unreadable, so each node's running config cannot be checked")
        prefix = "rendered-%s-" % pool["name"]
        drift = sorted(n["name"] for n in facts.get("nodes") or []
                       if (n.get("current_config") or "").startswith(prefix)
                       and n["current_config"] != pool.get("rendered_running")
                       and n["current_config"] not in running_configs)
        if drift:
            updating.append("node(s) %s run a different rendered config" % ", ".join(drift))
        kub = pool.get("kubelet")
        out.append({
            "surface": "kubelet/%s" % pool["name"], "kind": "kubelet", "subject": pool["name"],
            "min": kub.get("min") if kub else None,
            "ciphers": kub.get("ciphers") if kub else None,
            "groups": (kc_profile or inherited or {}).get("groups"),
            "basis": "rendered MachineConfig %s" % pool.get("rendered_running") if kub else None,
            "error": pool.get("error") if not kub else (
                None if kub.get("min") else "kubelet.conf sets no tlsMinVersion"),
            "note": note,
            "machine_count": pool.get("machine_count"),
            "manual_reason": (
                "; ".join(updating) + ": the assessed config may not be what every node runs"
            ) if updating else None,
        })
    if cluster.get("updating_to"):
        why = "cluster update to %s in progress; settings may change as components roll out" % cluster["updating_to"]
        for s in out:
            s["manual_reason"] = "; ".join(x for x in (s.get("manual_reason"), why) if x)
    measured = (facts.get("measurements") or {}).get("tls") or {}
    for s in out:
        if s["surface"] in measured:
            s["measured"] = measured[s["surface"]]
    return out


# --------------------------------------------------------------------------
# Handshake measurements (opt-in: pqc_measure=true)
# --------------------------------------------------------------------------

def tls_measurement(facts, surface):
    """The handshake measurement of a surface, or None when not measured or skipped."""
    m = ((facts.get("measurements") or {}).get("tls") or {}).get(surface)
    if not m or m.get("skipped"):
        return None
    return m


def measured_accepted(m, key):
    """Names the server accepted in one probe family (True only, never inconclusive)."""
    return sorted(g for g, v in (m.get(key) or {}).items() if v is True)


def _measured_evidence(m):
    ev = {"target": m.get("target"), "measured_at": m.get("measured_at")}
    if m.get("error"):
        ev["error"] = m["error"]
        return ev
    ev.update({
        "accepted_versions": [n for n in MEASURED_LEVELS if (m.get("versions") or {}).get(n) is True],
        "accepted_tls13_groups": measured_accepted(m, "groups_tls13"),
        "accepted_tls12_groups": measured_accepted(m, "groups_tls12"),
        "chosen_tls13_when_all_offered": m.get("chosen_tls13"),
    })
    if m.get("inconclusive"):
        ev["inconclusive"] = m["inconclusive"]
    return ev


def _join(*parts):
    return " ".join(p.strip() for p in parts if p) or None


def _with_version_measurement(fn, required):
    """Apply handshake measurements to a minimum-version control. A measured
    old version fails the control whatever the configuration says; a
    measurement never turns a FAIL or ERROR into a PASS."""
    def evaluate(ctx):
        out = []
        for res in fn(ctx):
            m = tls_measurement(ctx["facts"], res["subject"])
            if m is None:
                out.append(res)
                continue
            res = dict(res, evidence=dict(res["evidence"], measured=_measured_evidence(m)))
            if m.get("error"):
                res["note"] = _join(res.get("note"), "Handshake measurement failed: %s." % m["error"])
                out.append(res)
                continue
            versions = m.get("versions") or {}
            below = [n for n, lvl in MEASURED_LEVELS.items() if lvl < required and versions.get(n) is True]
            unclear = [n for n, lvl in MEASURED_LEVELS.items() if lvl < required and versions.get(n) is None]
            if below:
                label = ", ".join(TLS_LABEL[MEASURED_LEVELS[n]] for n in below)
                if res["status"] != "FAIL":
                    vulns = set(res.get("vulnerabilities") or []) | {"HNDL"}
                    if any(MEASURED_LEVELS[n] < 12 for n in below):
                        vulns.add("LEGACY_TLS")
                    res.update(status="FAIL", observed="measured: accepts %s" % label, vulnerabilities=sorted(vulns),
                               note=_join("A handshake at %s was accepted, although the configuration reads %s." % (
                                   label, res.get("observed") or "unknown"), res.get("note")))
                else:
                    res["note"] = _join(res.get("note"), "Measured: accepts %s." % label)
            elif unclear:
                res["note"] = _join(res.get("note"), "Measurement could not confirm that %s is refused (%s)." % (
                    ", ".join(TLS_LABEL[MEASURED_LEVELS[n]] for n in unclear),
                    "; ".join("%s" % (m.get("inconclusive") or {}).get(n, "no clear answer") for n in unclear)))
            elif res["status"] == "FAIL":
                res["note"] = _join(res.get("note"), "Measured: the endpoint refused every version below %s, "
                                                     "which the configuration allows. Check which settings apply."
                                    % TLS_LABEL[required])
            elif res["status"] == "PASS":
                res["note"] = _join(res.get("note"), "Confirmed by handshake.")
            out.append(res)
        return out
    return evaluate


def _mlkem_measured(res, m, fips):
    """KEX-01 with a handshake measurement. A configuration FAIL or ERROR stays."""
    res = dict(res, evidence=dict(res["evidence"], measured=_measured_evidence(m)))
    expected = "TLS 1.3 only, ML-KEM hybrid group accepted"
    if m.get("error"):
        res["note"] = _join(res.get("note"), "Handshake measurement failed: %s." % m["error"])
        if res["status"] == "PASS":  # a failed measurement never leaves a PASS standing
            res["status"] = "MANUAL"
        return res
    accepted = measured_accepted(m, "groups_tls13")
    if res["status"] in ("FAIL", "ERROR"):
        hybrid = [g for g in accepted if g in ML_KEM_GROUPS]
        if res["status"] == "FAIL" and hybrid and "no ML-KEM group configured" in (res.get("observed") or ""):
            res["note"] = _join(res.get("note"), "Measured: the endpoint accepts %s, so it does not use the "
                                                 "configured groups." % ", ".join(hybrid))
        return res
    versions = m.get("versions") or {}
    below = [n for n, lvl in MEASURED_LEVELS.items() if lvl < 13 and versions.get(n) is True]
    if below:
        return dict(res, status="FAIL", expected=expected, vulnerabilities=["HNDL"],
                    observed="measured: accepts %s (classical key exchange only)" % ", ".join(
                        TLS_LABEL[MEASURED_LEVELS[n]] for n in below),
                    note="A client that negotiates TLS 1.2 or earlier uses classical key exchange.")
    if versions.get("TLSv1.3") is not True:
        return dict(res, status="MANUAL", expected=expected, observed="measured: TLS 1.3 not confirmed",
                    note=(m.get("inconclusive") or {}).get("TLSv1.3") or "TLS 1.3 was refused")
    probes = m.get("groups_tls13") or {}
    hybrid = [g for g in accepted if g in ML_KEM_GROUPS]
    pure = [g for g in accepted if g in PURE_ML_KEM_GROUPS]
    classical = [g for g in accepted if g not in ML_KEM_GROUPS and g not in PURE_ML_KEM_GROUPS]
    fips_note = ("FIPS mode is %s; this is what the endpoint accepted." % fips) if fips != "off" else None
    unclear = [n for n, lvl in MEASURED_LEVELS.items() if lvl < 13 and versions.get(n) is None]
    if hybrid and unclear:
        return dict(res, status="MANUAL", expected=expected,
                    observed="measured: accepts %s; refusal of %s not confirmed" % (
                        ", ".join(hybrid), ", ".join(TLS_LABEL[MEASURED_LEVELS[n]] for n in unclear)),
                    note="A client that negotiates an older version uses classical key exchange. %s" % "; ".join(
                        "%s: %s" % (n, (m.get("inconclusive") or {}).get(n, "no clear answer")) for n in unclear))
    if hybrid:
        chosen = m.get("chosen_tls13")
        return dict(res, status="PASS", expected=expected,
                    observed="measured: TLS 1.3 only; accepts %s" % ", ".join(hybrid),
                    note=_join(
                        ("Offered every group, post-quantum first, it chose %s." % chosen) if chosen else None,
                        ("Classical groups are also accepted (%s): a client that does not offer ML-KEM still "
                         "connects without post-quantum protection." % ", ".join(classical)) if classical else None,
                        fips_note, "Measure again after upgrades."))
    if any(probes.get(g) is None for g in ML_KEM_GROUPS):
        return dict(res, status="MANUAL", expected=expected, observed="measured: ML-KEM probes inconclusive",
                    note="; ".join("%s: %s" % (k, v) for k, v in sorted((m.get("inconclusive") or {}).items())))
    if pure:
        return dict(res, status="MANUAL", expected=expected,
                    observed="measured: accepts pure %s, no hybrid group" % ", ".join(pure),
                    note="Post-quantum, but not hybrid. Confirm your policy accepts pure ML-KEM.")
    return dict(res, status="FAIL", expected=expected, vulnerabilities=["HNDL"],
                observed="measured: no ML-KEM group accepted (accepts %s)" % (", ".join(classical) or "nothing"),
                note=fips_note)


def _selector_matches(match_labels, expressions, labels):
    """Kubernetes label selector semantics; an empty selector matches nothing here."""
    if not match_labels and not expressions:
        return False
    if any(labels.get(k) != v for k, v in match_labels.items()):
        return False
    for e in expressions:
        key, op, values = e.get("key"), e.get("operator"), e.get("values") or []
        if op == "In" and labels.get(key) not in values:
            return False
        if op == "NotIn" and key in labels and labels[key] in values:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
        if op not in ("In", "NotIn", "Exists", "DoesNotExist"):
            return False
    return True


# --------------------------------------------------------------------------
# Evaluators: one per control. Each returns a list of result dicts:
# {subject, status, observed, expected, evidence, note, vulnerabilities}
# --------------------------------------------------------------------------

def _r(subject, status, observed=None, expected=None, evidence=None, note=None, vulnerabilities=None):
    return {"subject": subject, "status": status, "observed": observed, "expected": expected,
            "evidence": evidence or {}, "note": note, "vulnerabilities": vulnerabilities or []}


def _surface_min_eval(kinds, required=13):
    def evaluate(ctx):
        results = []
        for s in ctx["surfaces"]:
            if s["kind"] not in kinds:
                continue
            ev = {"basis": s["basis"], "inheritance": s["note"]}
            if s.get("machine_count") is not None:
                ev["machines"] = s["machine_count"]
            level = tls_level(s["min"])
            if s["error"] or level is None:
                results.append(_r(s["surface"], "ERROR", observed=s["min"], expected=TLS_LABEL[required],
                                  evidence=ev, note=s["error"] or "minimum TLS version unknown"))
            elif level >= required:
                results.append(_r(s["surface"], "PASS", TLS_LABEL[level], TLS_LABEL[required], ev))
            else:
                vulns = ["HNDL"] + (["LEGACY_TLS"] if level < 12 else [])
                results.append(_r(s["surface"], "FAIL", TLS_LABEL[level], TLS_LABEL[required], ev,
                                  note="accepts %s connections" % TLS_LABEL[level], vulnerabilities=vulns))
        return results
    return evaluate


NOT_PQC_READY = "Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03)."


def eval_legacy_protocols(ctx):
    results = []
    for s in ctx["surfaces"]:
        level = tls_level(s["min"])
        if s["error"] or level is None:
            results.append(_r(s["surface"], "ERROR", note=s["error"] or "minimum TLS version unknown"))
        elif level < 12:
            results.append(_r(s["surface"], "FAIL", TLS_LABEL[level], "TLS 1.2 or later",
                              {"basis": s["basis"]}, note=NOT_PQC_READY,
                              vulnerabilities=["LEGACY_TLS", "BEAST"] if level == 10 else ["LEGACY_TLS"]))
        elif level < 13:
            results.append(_r(s["surface"], "PASS", TLS_LABEL[level], "TLS 1.2 or later", {"basis": s["basis"]},
                              note="Classical baseline met. " + NOT_PQC_READY))
        else:
            results.append(_r(s["surface"], "PASS", TLS_LABEL[level], "TLS 1.2 or later", {"basis": s["basis"]}))
    return results


def eval_weak_ciphers(ctx):
    results = []
    for s in ctx["surfaces"]:
        level = tls_level(s["min"])
        if s["error"] or level is None:
            results.append(_r(s["surface"], "ERROR", note=s["error"] or "minimum TLS version unknown"))
            continue
        if level < 13 and not s["ciphers"]:
            results.append(_r(s["surface"], "MANUAL", "no cipher list configured", "AEAD suites with forward secrecy",
                              {"basis": s["basis"]},
                              note="The component uses its built-in default suites, which this audit cannot see"))
            continue
        weak = weak_ciphers(s["ciphers"] or [])
        if level == 13:
            # TLS 1.2 suites in the list are not negotiable at a TLS 1.3 minimum.
            results.append(_r(s["surface"], "PASS", "TLS 1.3 only: TLS 1.3 AEAD suites", "AEAD suites with forward secrecy",
                              {"basis": s["basis"], "configured_suites": len(s["ciphers"] or [])}))
        elif weak:
            vulns = sorted({v for w in weak for v in w["vulnerabilities"]})
            results.append(_r(s["surface"], "FAIL", "%d weak suite(s)" % len(weak), "AEAD suites with forward secrecy",
                              {"basis": s["basis"], "weak_suites": weak}, vulnerabilities=vulns))
        else:
            results.append(_r(s["surface"], "PASS", "%d suites, none weak" % len(s["ciphers"]),
                              "AEAD suites with forward secrecy", {"basis": s["basis"]}))
    return results


FIPS_KEX_NOTE = ("FIPS mode {state}: Red Hat states the OpenShift control plane's ML-KEM key exchange has no "
                 "FIPS-mode support, and in Red Hat's FIPS build of Go, FIPS mode limits TLS groups to P-256, "
                 "P-384 and P-521. Confirm what the endpoint negotiates (docs/VERIFY.md)")


def fips_state(facts):
    """'on' if any pool runs FIPS, 'off' if every pool is read and none does, else 'unknown'."""
    pools = facts.get("pools")
    if not pools:
        return "unknown"
    values = [p.get("fips") for p in pools]
    if any(v is True for v in values):
        return "on"
    return "off" if all(v is False for v in values) else "unknown"


def _fips_manual(surface, observed, expected, ev, fips):
    state = "is on" if fips == "on" else "could not be read"
    return _r(surface, "MANUAL", "%s; FIPS mode %s" % (observed, "on" if fips == "on" else "unknown"),
              expected, dict(ev, fips=fips), note=FIPS_KEX_NOTE.format(state=state))


def eval_mlkem(ctx):
    results = []
    fips = fips_state(ctx["facts"])
    cluster = ctx["facts"].get("cluster") or {}
    release = "%s.%s" % (cluster.get("major"), cluster.get("minor"))
    verified_surfaces = (ctx["platform"].get("mlkem_verified") or {}).get(release) or []
    for s in ctx["surfaces"]:
        before = len(results)
        _mlkem_config(results, s, release, verified_surfaces, fips)
        m = tls_measurement(ctx["facts"], s["surface"])
        if m is not None and len(results) > before:
            results[-1] = _mlkem_measured(results[-1], m, fips)
        skipped = (((ctx["facts"].get("measurements") or {}).get("tls") or {}).get(s["surface"]) or {}).get("skipped")
        if skipped and len(results) > before and results[-1]["status"] == "MANUAL":
            results[-1] = dict(results[-1], note="Not measured: %s.%s" % (skipped, "" if "no machines" in skipped else
                               " Confirm with a handshake from a node or pod (docs/VERIFY.md)."))
    return results


def _mlkem_config(results, s, release, verified_surfaces, fips):
    """KEX-01 from configuration alone (no measurement): never PASS."""
    level = tls_level(s["min"])
    ev = {"basis": s["basis"], "release": release,
          "configured_groups": s["groups"] or "component default"}
    if s["error"] or level is None:
        results.append(_r(s["surface"], "ERROR", evidence=ev, note=s["error"] or "minimum TLS version unknown"))
        return
    groups = s["groups"]
    if groups is not None and not any(g in ML_KEM_GROUPS for g in groups):
        results.append(_r(s["surface"], "FAIL", "no ML-KEM group configured", "ML-KEM hybrid group offered",
                          ev, vulnerabilities=["HNDL"]))
    elif level < 13:
        results.append(_r(s["surface"], "FAIL", "%s allowed (classical key exchange only)" % TLS_LABEL[level],
                          "TLS 1.3 only, ML-KEM hybrid group", ev,
                          note="TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange",
                          vulnerabilities=["HNDL"]))
    elif fips != "off":
        results.append(_fips_manual(s["surface"], "TLS 1.3 only", "TLS 1.3 only, ML-KEM hybrid group", ev, fips))
    elif groups is not None and "X25519MLKEM768" not in groups:
        results.append(_r(s["surface"], "MANUAL", "TLS 1.3 only; groups %s not verified by handshake" % ", ".join(groups),
                          "TLS 1.3 only, ML-KEM hybrid group", ev,
                          note="Confirm with a handshake that offers only the configured ML-KEM group: "
                               "just audit-measure, or docs/VERIFY.md"))
    elif s["surface"] in verified_surfaces:
        # The project's reference test is not evidence about this cluster: MANUAL until measured.
        results.append(_r(s["surface"], "MANUAL", "TLS 1.3 only; not measured on this cluster",
                          "TLS 1.3 only, ML-KEM hybrid group", ev,
                          note="This component accepted X25519MLKEM768 in the project's reference handshake test "
                               "on %s, not on this cluster. To measure this cluster: just audit-measure, "
                               "or docs/VERIFY.md" % release))
    else:
        results.append(_r(s["surface"], "MANUAL", "TLS 1.3 only; ML-KEM on %s not verified for this surface" % release,
                          "TLS 1.3 only, ML-KEM hybrid group", ev,
                          note="Confirm with a handshake that offers only X25519MLKEM768: just audit-measure, "
                               "or docs/VERIFY.md"))


def eval_cnsa_kex(ctx):
    """ML-KEM-1024 key establishment. Never PASS: groups come from configuration,
    not a handshake, and whether a hybrid group satisfies CNSA 2.0 is for the
    authorizing official. Best case is MANUAL with the configuration shown."""
    results = []
    fips = fips_state(ctx["facts"])
    gates = set(((ctx["facts"].get("featuregates") or {}).get("enabled")) or [])
    for s in ctx["surfaces"]:
        level = tls_level(s["min"])
        if s["error"] or level is None:
            results.append(_r(s["surface"], "ERROR", note=s["error"] or "minimum TLS version unknown"))
            continue
        groups = s["groups"] or []
        ev = {"configured_groups": groups or "component default", "fips": fips,
              "TLSGroupPreferences": "TLSGroupPreferences" in gates}
        problems = []
        if level < 13:
            problems.append("%s allowed (no ML-KEM)" % TLS_LABEL[level])
        if not any(g in ML_KEM_1024_GROUPS for g in groups):
            problems.append("no ML-KEM-1024 group configured")
        other = [g for g in groups if g not in ML_KEM_1024_GROUPS]
        if other:
            problems.append("profile also lists %s" % ", ".join(other))
        if "TLSGroupPreferences" not in gates:
            problems.append("TLSGroupPreferences feature gate not enabled, so custom groups are not applied")
        m = tls_measurement(ctx["facts"], s["surface"])
        if m is not None:
            ev["measured"] = _measured_evidence(m)
            if not m.get("error"):
                acc = measured_accepted(m, "groups_tls13")
                kem1024 = ML_KEM_1024_GROUPS + ("MLKEM1024",)
                other_acc = [g for g in acc if g not in kem1024]
                old = [n for n, lvl in MEASURED_LEVELS.items() if lvl < 13 and (m.get("versions") or {}).get(n)]
                if old:
                    problems.append("measured: accepts %s" % ", ".join(TLS_LABEL[MEASURED_LEVELS[n]] for n in old))
                if other_acc:
                    problems.append("measured: accepts %s" % ", ".join(other_acc))
                if not any(g in acc for g in kem1024):
                    problems.append("measured: no ML-KEM-1024 group accepted")
        if problems:
            results.append(_r(s["surface"], "FAIL", "; ".join(problems), "TLS 1.3 only, ML-KEM-1024 groups only", ev,
                              note="X25519MLKEM768 uses ML-KEM-768, which CNSA 2.0 does not accept"))
        else:
            results.append(_r(s["surface"], "MANUAL", "only ML-KEM-1024 hybrid groups configured",
                              "TLS 1.3 only, ML-KEM-1024 groups only", ev,
                              note="Configured, not observed. Confirm by handshake that nothing else is accepted, "
                                   "and confirm with your authorizing official that the hybrid group meets CNSA 2.0"
                                   + ("; FIPS mode %s" % fips if fips != "off" else "")))
    return results


def eval_profile_explicit(ctx):
    api = ctx["facts"].get("apiserver")
    if api is None:
        return [_r("apiserver/cluster", "ERROR", note=ctx["facts"]["sources"].get("apiserver", {}).get("error"))]
    prof = api.get("tls_profile")
    major = (ctx["facts"].get("cluster") or {}).get("major")
    if prof and prof.get("type"):
        return [_r("apiserver/cluster", "PASS", prof["type"], "explicit profile", {"tlsSecurityProfile": prof})]
    return [_r("apiserver/cluster", "FAIL", "unset (platform default %s)" % (default_profile(major, ctx["platform"]) or "unknown"),
               "explicit profile", {"tlsSecurityProfile": None},
               note="The effective profile changes when the platform default changes on upgrade")]


def eval_tls_adherence(ctx):
    facts = ctx["facts"]
    api, fg = facts.get("apiserver"), facts.get("featuregates")
    if api is None or fg is None:
        return [_r("apiserver/cluster", "ERROR", note="APIServer or FeatureGate unreadable")]
    if "TLSAdherence" not in fg.get("enabled", []):
        return [_r("apiserver/cluster", "NOT_APPLICABLE", "TLSAdherence feature gate not enabled",
                   "StrictAllComponents", {"feature_set": fg.get("feature_set")})]
    value = api.get("tls_adherence")
    if value == "StrictAllComponents":
        return [_r("apiserver/cluster", "PASS", value, "StrictAllComponents")]
    return [_r("apiserver/cluster", "FAIL", value or "unset (LegacyAdheringComponentsOnly)", "StrictAllComponents",
               note="Components that keep their own TLS settings do not follow the cluster profile")]


def eval_fips(ctx):
    pools = ctx["facts"].get("pools")
    required = bool(ctx["settings"].get("require_fips"))
    if pools is None:
        return [_r("machineconfigpools", "ERROR", note="MachineConfigPools unreadable")]
    if not pools:
        return [_r("machineconfigpools", "ERROR", note="no MachineConfigPools found (hosted control planes are not supported)")]
    results = []
    states = {}
    for pool in pools:
        if pool.get("fips") is None:
            results.append(_r("pool/%s" % pool["name"], "ERROR", note=pool.get("error") or "FIPS state unknown"))
            continue
        states[pool["name"]] = pool["fips"]
    values = set(states.values())
    for name, on in sorted(states.items()):
        observed = "enabled" if on else "disabled"
        if len(values) > 1:
            results.append(_r("pool/%s" % name, "FAIL", observed, "same on every pool",
                              note="FIPS mode differs between pools"))
        elif required:
            results.append(_r("pool/%s" % name, "PASS" if on else "FAIL", observed, "enabled",
                              note=None if on else "FIPS mode can only be enabled at installation"))
        else:
            results.append(_r("pool/%s" % name, "NOT_APPLICABLE", observed, "not required (require_fips: false)"))
    return results


def eval_encryption_at_rest(ctx):
    api = ctx["facts"].get("apiserver")
    if api is None:
        return [_r("apiserver/cluster", "ERROR", note="APIServer unreadable")]
    etype = api.get("encryption_type")
    expected = "aescbc, aesgcm or KMS, and encryption completed"
    if etype not in ("aescbc", "aesgcm", "KMS"):
        return [_r("apiserver/cluster", "FAIL", etype or "unset (identity: no encryption)", expected)]
    status = ctx["facts"].get("encryption_status") or {}
    unread = sorted(k for k, v in status.items() if v is None)
    done = {k: v for k, v in status.items() if v}
    incomplete = sorted("%s: %s" % (k, v.get("reason") or "no Encrypted condition")
                        for k, v in done.items() if not (v.get("status") == "True" and v.get("reason") == "EncryptionCompleted"))
    ev = {"type": etype, "conditions": status}
    if unread or not status:
        return [_r("apiserver/cluster", "ERROR", etype, expected, ev,
                   note="Encrypted condition unreadable for %s" % (", ".join(unread) or "all API servers"))]
    if incomplete:
        return [_r("apiserver/cluster", "FAIL", "%s requested; not complete (%s)" % (etype, "; ".join(incomplete)),
                   expected, ev, note="Data written before encryption finishes is not yet encrypted")]
    return [_r("apiserver/cluster", "PASS", "%s, EncryptionCompleted on all API servers" % etype, expected, ev)]


def _cert_bundles(ctx):
    yield from ctx["facts"].get("certificates") or []


def eval_cert_pq(ctx):
    results = []
    for b in _cert_bundles(ctx):
        if b.get("error") and not b.get("certs"):
            results.append(_r(b["source"], "ERROR", note=b["error"]))
            continue
        classical = [c for c in b["certs"] if not c["post_quantum"]]
        algs = sorted({c["signature_algorithm"] for c in classical})
        ev = {"certificates": len(b["certs"]), "classical": len(classical), "algorithms": algs}
        if classical:
            results.append(_r(b["source"], "FAIL", "%d classical signature(s): %s" % (len(classical), ", ".join(algs)),
                              "ML-DSA or SLH-DSA signatures", ev, vulnerabilities=["QUANTUM_SIGNATURE_FORGERY"],
                              note=b.get("error")))
        elif b.get("error"):
            results.append(_r(b["source"], "MANUAL", "parsed certificates are post-quantum", "ML-DSA or SLH-DSA signatures",
                              ev, note="Not every certificate could be assessed: %s" % b["error"]))
        else:
            results.append(_r(b["source"], "PASS", "all post-quantum", "ML-DSA or SLH-DSA signatures", ev))
    return results


def eval_cert_strength(ctx):
    results = []
    for b in _cert_bundles(ctx):
        if b.get("error") and not b.get("certs"):
            results.append(_r(b["source"], "ERROR", note=b["error"]))
            continue
        weak, unknown = [], []
        for c in b["certs"]:
            kt, ks = c["key_type"], c["key_size"] or 0
            sig = (c["signature_algorithm"] or "").lower()
            digest = (c.get("signature_hash") or "").lower()
            if kt in ("RSA", "DSA") and ks < 2048:
                weak.append("%s: %s-%d" % (c["subject"], kt, ks))
            elif kt.startswith("EC-") and ks < 256:
                weak.append("%s: %s" % (c["subject"], kt))
            elif digest in ("sha1", "md5") or "sha1" in sig or "md5" in sig:
                weak.append("%s: %s with %s" % (c["subject"], c["signature_algorithm"], digest or "SHA-1/MD5"))
            elif kt in ("unknown", "unsupported") and not c.get("post_quantum"):
                unknown.append("%s: key type not recognized" % c["subject"])
        if not weak and unknown:
            b = dict(b, error="; ".join(x for x in [b.get("error")] + unknown if x))
        if weak:
            results.append(_r(b["source"], "FAIL", "%d weak certificate(s)" % len(weak),
                              "RSA >= 2048, EC >= P-256, SHA-2 or better", {"weak": weak},
                              vulnerabilities=["WEAK_CLASSICAL_KEY"], note=b.get("error")))
        elif b.get("error"):
            results.append(_r(b["source"], "MANUAL", "%d certificate(s) parsed, none weak" % len(b["certs"]),
                              "RSA >= 2048, EC >= P-256, SHA-2 or better",
                              note="Not every certificate could be assessed: %s" % b["error"]))
        else:
            results.append(_r(b["source"], "PASS", "%d certificate(s), none weak" % len(b["certs"]),
                              "RSA >= 2048, EC >= P-256, SHA-2 or better"))
    return results


def eval_cert_expired(ctx):
    now = ctx["now"]
    results = []
    for b in _cert_bundles(ctx):
        if b.get("error") and not b.get("certs"):
            results.append(_r(b["source"], "ERROR", note=b["error"]))
            continue
        expired = [c for c in b["certs"] if (_parse_ts(c["not_after"]) or now) < now]
        if expired:
            results.append(_r(b["source"], "FAIL", "%d expired" % len(expired), "no expired certificates",
                              {"expired": ["%s (expired %s)" % (c["subject"], c["not_after"]) for c in expired]},
                              note=b.get("error")))
        elif b.get("error"):
            results.append(_r(b["source"], "MANUAL", "none of the parsed certificates expired", "no expired certificates",
                              note="Not every certificate could be assessed: %s" % b["error"]))
        else:
            results.append(_r(b["source"], "PASS", "none expired", "no expired certificates"))
    return results


def eval_operators_healthy(ctx):
    cos = ctx["facts"].get("clusteroperators")
    if cos is None:
        return [_r("clusteroperators", "ERROR", note="ClusterOperators unreadable")]
    if not cos:
        return [_r("clusteroperators", "ERROR", note="no ClusterOperators found")]
    bad = ["%s (Available=%s Degraded=%s Progressing=%s)" % (c["name"], c["available"], c["degraded"], c["progressing"])
           for c in cos if c["available"] != "True" or c["degraded"] != "False" or c["progressing"] != "False"]
    if bad:
        return [_r("clusteroperators", "FAIL", "%d not settled" % len(bad), "all Available, not Degraded or Progressing",
                   {"operators": bad})]
    return [_r("clusteroperators", "PASS", "%d settled" % len(cos), "all Available, not Degraded or Progressing")]


def eval_pool_labels(ctx):
    pools = ctx["facts"].get("pools")
    if pools is None:
        return [_r("machineconfigpools", "ERROR", note="MachineConfigPools unreadable")]
    if not pools:
        return [_r("machineconfigpools", "ERROR", note="no MachineConfigPools found (hosted control planes are not supported)")]
    results = []
    for pool in pools:
        expected = SELECTOR_LABEL_PREFIX + pool["name"]
        if pool["has_selector_label"]:
            results.append(_r("pool/%s" % pool["name"], "PASS", "label present", expected))
        else:
            results.append(_r("pool/%s" % pool["name"], "FAIL", "label missing", expected,
                              note="oc label mcp %s %s=" % (pool["name"], expected)))
    return results


CONTROL_PLANE_POOL = "master"


def eval_break_glass_ssh(ctx):
    """Can a control-plane node be reached over SSH at all? Read from the
    API; the login itself is proven by the companion project (just
    ssh-verify), never here."""
    pools = ctx["facts"].get("pools")
    if pools is None:
        return [_r("machineconfigpools", "ERROR", note="MachineConfigPools unreadable")]
    if not pools:
        return [_r("machineconfigpools", "ERROR", note="no MachineConfigPools found (hosted control planes are not supported)")]
    subject = "sshd/%s/break-glass" % CONTROL_PLANE_POOL
    expected = "at least one authorized SSH key"
    ev = "rendered MachineConfig (authorized keys)"
    pool = next((p for p in pools if p["name"] == CONTROL_PLANE_POOL), None)
    if pool is None:
        return [_r(subject, "ERROR", note="no MachineConfigPool named %s" % CONTROL_PLANE_POOL)]
    if pool.get("error") or pool.get("ssh") is None:
        return [_r(subject, "ERROR", note=pool.get("error") or "rendered config not read")]
    keys = pool["ssh"].get("authorized_keys") or []
    usable = [k for k in keys if not k.get("error")]
    if usable:
        return [_r(subject, "PASS", "%d authorized" % len(usable), expected, ev,
                   "Read from the API, not a login. Prove the login with ansible-ocp-pqc-remediate: just ssh-verify")]
    observed = "%d authorized, none readable" % len(keys) if keys else "none authorized"
    return [_r(subject, "FAIL", observed, expected, ev,
               "SSH break-glass is not possible. Add a key to the 99-master-ssh MachineConfig, or confirm "
               "console access to every control-plane node, before a control-plane change")]


# --------------------------------------------------------------------------
# SSH, IPsec, image signing
# --------------------------------------------------------------------------

SSH_PQ_KEX = re.compile(r"^mlkem")
MEASURE_HINT = "measure with: just audit-measure (reads the server's offer; no login)"


def _pools_or_error(ctx):
    pools = ctx["facts"].get("pools")
    if pools is None:
        err = (ctx["facts"].get("sources", {}).get("machineconfigpools") or {}).get("error") or "not read"
        return None, [_r("pools", "ERROR", note="MachineConfigPools: %s" % err)]
    return pools, None


def _ssh_measured(ctx, pool):
    return ((ctx["facts"].get("measurements") or {}).get("ssh") or {}).get(pool)


def _ssh_config_text(ssh):
    policy = ssh.get("crypto_policy") or "not set by MachineConfig (image default)"
    text = "crypto-policy %s" % policy
    for path, d in sorted((ssh.get("sshd_overrides") or {}).items()):
        if d.get("kexalgorithms"):
            text += "; %s sets KexAlgorithms %s" % (path, d["kexalgorithms"])
    return text


def eval_ssh_kex(ctx):
    pools, err = _pools_or_error(ctx)
    if err:
        return err
    out = []
    expected = "ML-KEM hybrid offered (mlkem768x25519-sha256)"
    for pool in pools:
        subject = "sshd/%s" % pool["name"]
        if pool.get("error") or pool.get("ssh") is None:
            out.append(_r(subject, "ERROR", note=pool.get("error") or "rendered config not read"))
            continue
        config = _ssh_config_text(pool["ssh"])
        m = _ssh_measured(ctx, pool["name"])
        if m and m.get("skipped"):
            out.append(_r(subject, "NOT_APPLICABLE", config, expected, "rendered MachineConfig", m["skipped"]))
            continue
        if m is None:
            out.append(_r(subject, "MANUAL", config, expected, "rendered MachineConfig",
                          "The SSH key exchange a node offers is not in the API: %s" % MEASURE_HINT))
            continue
        ev = "measured: SSH server offer from node %s" % m.get("node", "?")
        if m.get("error"):
            out.append(_r(subject, "MANUAL", config, expected, ev, "measurement failed: %s" % m["error"]))
            continue
        kex = [k for k in m.get("kex") or [] if not k.startswith("ext-info") and not k.startswith("kex-strict")]
        pq = [k for k in kex if SSH_PQ_KEX.search(k)]
        classical = [k for k in kex if not SSH_PQ_KEX.search(k) and not k.startswith("sntrup")]
        if pq:
            note = "Classical key exchange is still offered: %s" % ", ".join(classical) if classical else None
            out.append(_r(subject, "PASS", "offers %s (preferred: %s)" % (", ".join(pq), kex[0]), expected, ev, note))
        elif any(k.startswith("sntrup") for k in kex):
            out.append(_r(subject, "FAIL", "offers %s" % ", ".join(kex), expected, ev,
                          "sntrup761x25519 is post-quantum but not a NIST-standardized algorithm",
                          ["HNDL"]))
        else:
            out.append(_r(subject, "FAIL", "offers %s" % ", ".join(kex) or "nothing", expected, ev,
                          None, ["HNDL"]))
    return out


def _ssh_key_subject(pool, key):
    return "sshd/%s/%s key %s" % (pool, key.get("user", "?"), (key.get("fingerprint") or "?")[:19])


def _ssh_key_label(key):
    return "%s%s" % (key.get("type"), " %s-bit" % key["bits"] if key.get("bits") else "")


def eval_ssh_key_strength(ctx):
    pools, err = _pools_or_error(ctx)
    if err:
        return err
    out = []
    expected = "RSA 2048 bits or more, ECDSA or EdDSA; no DSA"
    for pool in pools:
        if pool.get("error") or pool.get("ssh") is None:
            out.append(_r("sshd/%s" % pool["name"], "ERROR", note=pool.get("error") or "rendered config not read"))
            continue
        keys = pool["ssh"].get("authorized_keys") or []
        for key in keys:
            subject = _ssh_key_subject(pool["name"], key)
            ev = "rendered MachineConfig (authorized key)"
            if key.get("error"):
                out.append(_r(subject, "ERROR", key.get("type"), expected, ev, key["error"]))
            elif key["type"].replace("-cert-v01@openssh.com", "") == "ssh-dss":
                out.append(_r(subject, "FAIL", _ssh_key_label(key), expected, ev,
                              "DSA is not approved for signature generation (FIPS 186-5)", ["WEAK_CLASSICAL_KEY"]))
            elif key["type"].startswith("ssh-rsa") and (key.get("bits") or 0) < 2048:
                out.append(_r(subject, "FAIL", _ssh_key_label(key), expected, ev,
                              "RSA below 2048 bits is below 112-bit security", ["WEAK_CLASSICAL_KEY"]))
            else:
                out.append(_r(subject, "PASS", _ssh_key_label(key), expected, ev))
        if not keys:
            out.append(_r("sshd/%s/authorized keys" % pool["name"], "NOT_APPLICABLE",
                          note="no authorized keys in the rendered config"))
        m = _ssh_measured(ctx, pool["name"])
        subject = "sshd/%s/host keys" % pool["name"]
        if m and m.get("skipped"):
            out.append(_r(subject, "NOT_APPLICABLE", note=m["skipped"]))
            continue
        if m is None or m.get("error"):
            out.append(_r(subject, "MANUAL", None, expected, None,
                          "measurement failed: %s" % m["error"] if m else "Host keys are not in the API: " + MEASURE_HINT))
            continue
        algs = m.get("host_key_algorithms") or []
        ev = "measured: SSH server offer from node %s" % m.get("node", "?")
        if "ssh-dss" in algs:
            out.append(_r(subject, "FAIL", ", ".join(algs), expected, ev, "the node offers a DSA host key",
                          ["WEAK_CLASSICAL_KEY"]))
        else:
            out.append(_r(subject, "PASS", ", ".join(algs), expected, ev,
                          "Key sizes are not part of the offer; check an RSA host key's size on the node"
                          if any(a.startswith("rsa-sha2") or a == "ssh-rsa" for a in algs) else None))
    return out


def eval_ssh_pq_auth(ctx):
    pools, err = _pools_or_error(ctx)
    if err:
        return err
    out = []
    expected = "post-quantum signature key (ML-DSA or SLH-DSA)"
    for pool in pools:
        if pool.get("error") or pool.get("ssh") is None:
            out.append(_r("sshd/%s" % pool["name"], "ERROR", note=pool.get("error") or "rendered config not read"))
            continue
        for key in pool["ssh"].get("authorized_keys") or []:
            subject = _ssh_key_subject(pool["name"], key)
            ev = "rendered MachineConfig (authorized key)"
            if key.get("post_quantum"):
                out.append(_r(subject, "PASS", _ssh_key_label(key), expected, ev))
            elif key.get("error"):
                out.append(_r(subject, "ERROR", key.get("type"), expected, ev, key["error"]))
            else:
                out.append(_r(subject, "FAIL", _ssh_key_label(key), expected, ev, None, ["QUANTUM_SIGNATURE_FORGERY"]))
        m = _ssh_measured(ctx, pool["name"])
        subject = "sshd/%s/host keys" % pool["name"]
        if m and m.get("skipped"):
            out.append(_r(subject, "NOT_APPLICABLE", note=m["skipped"]))
            continue
        if m is None or m.get("error"):
            out.append(_r(subject, "MANUAL", None, expected, None,
                          "measurement failed: %s" % m["error"] if m else "Host keys are not in the API: " + MEASURE_HINT))
            continue
        algs = m.get("host_key_algorithms") or []
        ev = "measured: SSH server offer from node %s" % m.get("node", "?")
        if any(re.search(r"ml-?dsa|slh-?dsa", a, re.I) for a in algs):
            out.append(_r(subject, "PASS", ", ".join(algs), expected, ev))
        else:
            out.append(_r(subject, "FAIL", ", ".join(algs), expected, ev, None, ["QUANTUM_SIGNATURE_FORGERY"]))
    return out


def eval_ipsec(ctx):
    facts = ctx["facts"]
    net = facts.get("network")
    if net is None:
        err = (facts.get("sources", {}).get("network") or {}).get("error") or "not collected"
        return [_r("network/cluster", "ERROR", note="Network operator config: %s" % err)]
    if net.get("type") != "OVNKubernetes":
        return [_r("network/cluster", "NOT_APPLICABLE", net.get("type"), "OVNKubernetes",
                   note="OVN-Kubernetes IPsec applies only to the OVNKubernetes network type")]
    cluster = facts.get("cluster") or {}
    nodes = facts.get("nodes")
    if cluster.get("control_plane_topology") == "SingleReplica" and nodes is not None and len(nodes) == 1:
        return [_r("network/cluster", "NOT_APPLICABLE", "IPsec %s" % net["ipsec_mode"],
                   note="single node: pod traffic never crosses between nodes")]
    ev = "Network operator spec.defaultNetwork.ovnKubernetesConfig.ipsecConfig"
    expected = "IPsec Full (pod-to-pod traffic between nodes encrypted)"
    mode = net.get("ipsec_mode")
    if mode == "Full":
        return [_r("network/cluster", "MANUAL", "IPsec Full", expected, ev,
                   "Encrypted, but the IKE key exchange is not in the API and is classical unless ML-KEM is "
                   "configured; review the IPsec configuration on a node")]
    note = ("External encrypts traffic to hosts outside the cluster only" if mode == "External" else
            "Pod traffic between nodes is not encrypted by the platform. If every application encrypts its own "
            "traffic, record that as a risk acceptance")
    return [_r("network/cluster", "FAIL", "IPsec %s" % mode, expected, ev, note, ["CLEARTEXT_TRANSIT"])]


def eval_image_signing(ctx):
    facts = ctx["facts"]
    ip = facts.get("image_policies")
    if ip is None:
        err = "; ".join("%s: %s" % (s, (facts.get("sources", {}).get(s) or {}).get("error") or "not collected")
                        for s in ("clusterimagepolicies", "imagepolicies"))
        return [_r("image-policies", "ERROR", note=err)]
    out = []
    if ip.get("error"):
        out.append(_r("image-policies", "ERROR", note=ip["error"]))
    if not ip["policies"] and not ip.get("error"):
        return [_r("image-policies", "NOT_APPLICABLE", note="no ClusterImagePolicy or ImagePolicy is configured")]
    expected = "post-quantum signature key (ML-DSA or SLH-DSA)"
    for pol in ip["policies"]:
        ev = "%s %s (%s)" % ("ClusterImagePolicy" if pol["scope"] == "cluster" else "ImagePolicy",
                             pol["name"], pol.get("policy_type"))
        if pol.get("error"):
            out.append(_r(pol["name"], "ERROR", None, expected, ev, pol["error"]))
        for key in pol["keys"]:
            subject = "%s/%s" % (pol["name"], key["role"])
            label = "%s%s" % (key["key_type"], "-%s" % key["key_size"] if key.get("key_size") and
                              key["key_type"] in ("RSA", "DSA") else "")
            if key.get("error"):
                out.append(_r(subject, "ERROR", label, expected, ev, key["error"]))
            elif key.get("post_quantum"):
                out.append(_r(subject, "PASS", label, expected, ev))
            else:
                weak = (key["key_type"] == "RSA" and (key.get("key_size") or 0) < 2048) or key["key_type"] == "DSA"
                out.append(_r(subject, "FAIL", label, expected, ev,
                              "also below the classical minimum (112-bit)" if weak else None,
                              ["QUANTUM_SIGNATURE_FORGERY"]))
    return out


def _with_surface_caveats(fn):
    def evaluate(ctx):
        reasons = {s["surface"]: s.get("manual_reason") for s in ctx["surfaces"] if s.get("manual_reason")}
        out = []
        for res in fn(ctx):
            why = reasons.get(res["subject"])
            if why and res["status"] == "PASS":
                res = dict(res, status="MANUAL", note="Not provable: %s" % why)
            elif why and res["status"] in ("FAIL", "MANUAL"):
                res = dict(res, note="; ".join(x for x in (res.get("note"), why) if x))
            out.append(res)
        return out
    return evaluate


EVALUATORS = {
    "control_plane_tls13": _with_surface_caveats(_with_version_measurement(_surface_min_eval(("control-plane",)), 13)),
    "ingress_tls13": _with_surface_caveats(_with_version_measurement(_surface_min_eval(("ingress",)), 13)),
    "kubelet_tls13": _with_surface_caveats(_with_version_measurement(_surface_min_eval(("kubelet",)), 13)),
    "legacy_protocols": _with_surface_caveats(_with_version_measurement(eval_legacy_protocols, 12)),
    "weak_ciphers": _with_surface_caveats(eval_weak_ciphers),
    "mlkem_key_exchange": _with_surface_caveats(eval_mlkem),
    "cnsa_key_exchange": _with_surface_caveats(eval_cnsa_kex),
    "profile_explicit": eval_profile_explicit,
    "tls_adherence": eval_tls_adherence,
    "fips_mode": eval_fips,
    "encryption_at_rest": eval_encryption_at_rest,
    "cert_post_quantum": eval_cert_pq,
    "cert_classical_strength": eval_cert_strength,
    "cert_expired": eval_cert_expired,
    "operators_healthy": eval_operators_healthy,
    "pool_selector_labels": eval_pool_labels,
    "break_glass_ssh": eval_break_glass_ssh,
    "ssh_key_exchange": eval_ssh_kex,
    "ssh_key_strength": eval_ssh_key_strength,
    "ssh_post_quantum_auth": eval_ssh_pq_auth,
    "ipsec": eval_ipsec,
    "image_signing": eval_image_signing,
}


# --------------------------------------------------------------------------
# Evaluation, exceptions, summary, comparison
# --------------------------------------------------------------------------

def _applies(control, major, frameworks):
    applies = control.get("applies_to") or {}
    majors = applies.get("majors")
    if majors and major is not None and major not in majors:
        return False, "applies to OpenShift %s only" % ", ".join("%s.x" % m for m in majors)
    needs = applies.get("frameworks")
    if needs and not set(needs) & set(frameworks or []):
        return False, "only assessed when framework %s is selected" % " or ".join(needs)
    return True, None


def _expiry_end(value):
    """End of validity: a plain date (2027-06-30) lasts through that whole UTC day."""
    text = str(value).strip() if value is not None else ""
    if re.match(r"^\d{4}-\d{2}-\d{2}$", text):
        start = _parse_ts(text)
        return start + _dt.timedelta(days=1) if start else None
    return _parse_ts(value)


def _exception_for(exceptions, control_id, subject, now):
    for exc in exceptions or []:
        if exc.get("control") != control_id:
            continue
        if not fnmatch.fnmatchcase(subject, str(exc.get("subject", "*"))):
            continue
        return exc
    return None


def evaluate(facts, catalog, platform, settings=None, exceptions=None, now=None):
    """Return findings for every control in the catalog."""
    settings = settings or {}
    override = _parse_ts(now)
    collected = _parse_ts(facts.get("collected_at"))
    if override and collected and override < collected.replace(hour=0, minute=0, second=0, microsecond=0):
        raise ValueError("assessment time %s is earlier than the evidence (%s); refusing to backdate"
                         % (now, facts.get("collected_at")))
    now = override or _dt.datetime.now(_dt.timezone.utc)
    major = (facts.get("cluster") or {}).get("major")
    frameworks = settings.get("frameworks") or []
    ctx = {"facts": facts, "platform": platform, "settings": settings, "now": now,
           "surfaces": surfaces(facts, platform)}
    findings = []
    for control in catalog.get("controls", []):
        cid = control["id"]
        applies, why = _applies(control, major, frameworks)
        if not applies:
            results = [_r("cluster", "NOT_APPLICABLE", note=why)]
        else:
            fn = EVALUATORS.get(control.get("evaluator"))
            if fn is None:
                results = [_r("cluster", "ERROR", note="no evaluator named %r" % control.get("evaluator"))]
            else:
                try:
                    results = fn(ctx) or [_r("cluster", "NOT_APPLICABLE", note="nothing to assess")]
                except Exception as exc:  # an evaluator bug must not read as a pass
                    results = [_r("cluster", "ERROR", note="evaluator failed: %s" % exc)]
        for res in results:
            finding = dict(res)
            finding.update({
                "control_id": cid,
                "title": control.get("title"),
                "severity": control.get("severity", "medium"),
                "scored": control.get("scored", True),
                "category": control.get("category"),
                "id": "%s:%s" % (cid, res["subject"]),
            })
            if finding["status"] == "FAIL":
                exc = _exception_for(exceptions, cid, res["subject"], now)
                if exc:
                    expires = _expiry_end(exc.get("expires"))
                    if expires and now < expires:
                        finding["status"] = "RISK_ACCEPTED"
                        finding["exception"] = exc
                    else:
                        finding["exception_expired"] = exc
                        finding["note"] = ((finding.get("note") or "") +
                                           "; risk acceptance expired %s" % exc.get("expires")).lstrip("; ")
            findings.append(finding)
    ids = [f["id"] for f in findings]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:  # compare() keys findings by id; duplicates would hide results
        raise ValueError("duplicate finding ids: %s" % ", ".join(dupes))
    order = {s: i for i, s in enumerate(STATUSES)}
    sev = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order.get(f["status"], 9), sev.get(f["severity"], 9), f["control_id"], f["subject"]))
    return findings


def summarize(findings):
    scored = [f for f in findings if f.get("scored", True)]
    by_status = {s: 0 for s in STATUSES}
    for f in scored:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
    open_by_severity = {s: 0 for s in SEVERITIES}
    for f in scored:
        if f["status"] in OPEN_STATUSES:
            open_by_severity[f["severity"]] = open_by_severity.get(f["severity"], 0) + 1
    controls = {}
    for f in scored:
        c = controls.setdefault(f["control_id"], {"title": f["title"], "severity": f["severity"], "statuses": set()})
        c["statuses"].add(f["status"])
    control_status = {}
    for cid, c in controls.items():
        st = c["statuses"]
        if st & {"FAIL", "ERROR"}:
            control_status[cid] = "OPEN"
        elif "MANUAL" in st:
            control_status[cid] = "NEEDS_REVIEW"
        elif st == {"NOT_APPLICABLE"}:
            control_status[cid] = "NOT_APPLICABLE"
        elif "RISK_ACCEPTED" in st:
            control_status[cid] = "RISK_ACCEPTED"
        else:
            control_status[cid] = "SATISFIED"
    total_open = sum(by_status[s] for s in OPEN_STATUSES)
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    attention = sorted((cid for cid, st in control_status.items() if st in ("OPEN", "NEEDS_REVIEW")),
                       key=lambda cid: (rank.get(controls[cid]["severity"], 9), cid))
    return {
        "findings_total": len(scored),
        "by_status": by_status,
        "open_total": total_open,
        "open_by_severity": open_by_severity,
        "controls": dict(sorted(control_status.items())),
        "controls_open": sorted(c for c, s in control_status.items() if s == "OPEN"),
        "controls_attention": attention,
        "unscored_open": sorted(f["id"] for f in findings if not f.get("scored", True) and f["status"] in OPEN_STATUSES),
    }


def deadlines(catalog, control_ids):
    """Deadlines of the given controls, one row per requirement, by date."""
    rows = {}
    wanted = set(control_ids or [])
    for control in catalog.get("controls", []):
        if control["id"] not in wanted:
            continue
        for d in control.get("deadlines") or []:
            key = (str(d["date"]), d["source"], d["applies"])
            rows.setdefault(key, []).append(control["id"])
    return [{"date": k[0], "source": k[1], "applies": k[2], "controls": sorted(v)} for k, v in sorted(rows.items())]


def compare(before, after):
    """Diff two findings lists (by finding id).

    Only a finding that is now PASS counts as resolved. A finding that is now
    risk-accepted, not applicable, or no longer produced at all is reported
    separately: those are scope or decision changes, not fixes.
    """
    for run in (before, after):
        ids = [f["id"] for f in run]
        if len(ids) != len(set(ids)):
            raise ValueError("a run has duplicate finding ids; cannot compare reliably")
    b = {f["id"]: f for f in before}
    a = {f["id"]: f for f in after}
    open_s = set(OPEN_STATUSES)
    out = {"resolved": [], "accepted": [], "no_longer_assessed": [], "new": [], "still_open": [],
           "regressed": [], "changed": []}

    def row(fid, fb_status, fa_status, f):
        return {"id": fid, "before": fb_status, "after": fa_status, "title": f["title"], "subject": f["subject"]}

    for fid, fa in sorted(a.items()):
        fb = b.get(fid)
        if fb is None:
            if fa["status"] in open_s:
                out["new"].append(fa)
            continue
        if fb["status"] in open_s and fa["status"] not in open_s:
            bucket = {"PASS": "resolved", "RISK_ACCEPTED": "accepted"}.get(fa["status"], "no_longer_assessed")
            out[bucket].append(row(fid, fb["status"], fa["status"], fa))
        elif fb["status"] not in open_s and fa["status"] in open_s:
            out["regressed"].append(row(fid, fb["status"], fa["status"], fa))
        elif fa["status"] in open_s:
            out["still_open"].append(fa)
        elif fb["status"] != fa["status"]:
            out["changed"].append(row(fid, fb["status"], fa["status"], fa))
    # Anything the newer run no longer produces is lost coverage (often a
    # failed read that collapsed per-pool results), whatever its old status.
    for fid, fb in sorted(b.items()):
        if fid not in a and fb["status"] != "NOT_APPLICABLE":
            out["no_longer_assessed"].append(row(fid, fb["status"], "not in this run", fb))
    return out
