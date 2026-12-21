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
        from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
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
            key = cert.public_key()
            if isinstance(key, rsa.RSAPublicKey):
                key_type, key_size = "RSA", key.key_size
            elif isinstance(key, ec.EllipticCurvePublicKey):
                key_type, key_size = "EC-%s" % key.curve.name, key.curve.key_size
            elif isinstance(key, ed25519.Ed25519PublicKey):
                key_type, key_size = "Ed25519", 256
            elif isinstance(key, ed448.Ed448PublicKey):
                key_type, key_size = "Ed448", 456
            elif type(key).__name__.endswith("DSAPublicKey") and hasattr(key, "key_size"):
                key_type, key_size = "DSA", key.key_size  # no dsa import: deprecated module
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

    facts["certificates"] = []
    seen = [b["source"] for b in bundles or []]
    for bundle in bundles or []:
        src = bundle["source"]
        name = src if seen.count(src) == 1 else "%s/%s" % (src, bundle.get("key", "ca-bundle.crt"))
        cm = _single(raw, "cm:%s" % src, sources)
        if cm is None:
            facts["certificates"].append({"source": name, "error": sources["cm:%s" % src]["error"], "certs": []})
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
            "manual_reason": ("; ".join(updating) + ": the assessed config may not be what every node runs")
                             if updating else None,
        })
    if cluster.get("updating_to"):
        why = "cluster update to %s in progress; settings may change as components roll out" % cluster["updating_to"]
        for s in out:
            s["manual_reason"] = "; ".join(x for x in (s.get("manual_reason"), why) if x)
    return out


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
        level = tls_level(s["min"])
        ev = {"basis": s["basis"], "release": release,
              "configured_groups": s["groups"] or "component default"}
        if s["error"] or level is None:
            results.append(_r(s["surface"], "ERROR", evidence=ev, note=s["error"] or "minimum TLS version unknown"))
            continue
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
                              note="Confirm with a handshake that offers only the configured ML-KEM group (docs/VERIFY.md)"))
        elif s["surface"] in verified_surfaces:
            results.append(_r(s["surface"], "PASS", "TLS 1.3 only; X25519MLKEM768 verified for this surface on %s" % release,
                              "TLS 1.3 only, ML-KEM hybrid group", ev,
                              note="Verified by handshake on this release; re-verify after upgrades"))
        else:
            results.append(_r(s["surface"], "MANUAL", "TLS 1.3 only; ML-KEM on %s not verified for this surface" % release,
                              "TLS 1.3 only, ML-KEM hybrid group", ev,
                              note="Confirm with a handshake that offers only X25519MLKEM768 (see docs/VERIFY.md)"))
    return results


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
            problems.append("also accepts %s" % ", ".join(other))
        if "TLSGroupPreferences" not in gates:
            problems.append("TLSGroupPreferences feature gate not enabled, so custom groups are not applied")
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
    for bundle in ctx["facts"].get("certificates") or []:
        yield bundle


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
    "control_plane_tls13": _with_surface_caveats(_surface_min_eval(("control-plane",))),
    "ingress_tls13": _with_surface_caveats(_surface_min_eval(("ingress",))),
    "kubelet_tls13": _with_surface_caveats(_surface_min_eval(("kubelet",))),
    "legacy_protocols": _with_surface_caveats(eval_legacy_protocols),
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
