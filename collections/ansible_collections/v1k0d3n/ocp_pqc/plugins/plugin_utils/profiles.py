# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-compliance
# Apache License 2.0 (see LICENSE)
"""Dated framework profiles, judged against a CycloneDX CBOM.

A profile (roles/assess/files/profiles/*.yml) is an ordered list of rules.
Each rule matches one kind of use and gives a verdict timeline:

    - match: {kind: key-exchange, quantum_vulnerable: true}
      verdicts: [{verdict: allowed}, {from: "2031-01-01", verdict: deprecated}]

The CBOM is turned into uses (extract_uses): every TLS version, cipher
suite and key exchange an endpoint allows, every certificate signature and
every public key. The first rule that matches a use decides its verdict on
the assessment date, and the next change is shown.

Rules every function here follows:
  * Missing evidence is never "allowed". A use whose algorithm is unknown
    (for example, TLS 1.3 groups that are not in the evidence) gets the
    verdict "unknown" unless a rule says otherwise.
  * A use no rule matches is "not judged", counted and shown, never allowed.
  * Pure Python, no Ansible imports. Works on any CycloneDX 1.6/1.7 CBOM.
"""
from __future__ import annotations

import datetime as _dt
import fnmatch
import re

from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils.cbom import ALGORITHMS, COMBINERS, PROP, TLS_GROUPS

VERDICTS = ("disallowed", "unknown", "deprecated", "not_judged", "allowed")  # worst first
PQ_FAMILIES = {"ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS", "HQC", "FrodoKEM", "Classic-McEliece"}
QV_FAMILIES = {"RSAES-OAEP", "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS", "ECDH", "ECDSA", "EdDSA", "DSA",
               "FFDH", "MQV", "ECIES", "ElGamal", "SM2"}
PQ_NAME_PREFIXES = ("ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "HSS", "XMSS", "HQC")
# Name prefix -> family, for pq_family (HSS is the multi-tree form of LMS).
PQ_PREFIX_FAMILY = {"HSS": "LMS"}
# Parameter sets each standard defines. A family listed here gets pq_family
# only when its parameter set is one of these, from the name or
# parameterSetIdentifier (and the two agree). LMS and XMSS (SP 800-208) are
# not checked: their sets have no common naming in CBOMs.
PQ_PARAM_SETS = {
    "ML-KEM": {"standard": "FIPS 203", "sets": ["512", "768", "1024"]},
    "ML-DSA": {"standard": "FIPS 204", "sets": ["44", "65", "87"]},
    "SLH-DSA": {"standard": "FIPS 205",
                "sets": ["%s-%s%s" % (h, n, v) for h in ("SHA2", "SHAKE") for n in ("128", "192", "256")
                         for v in ("s", "f")]},
}
# SP 800-57 Part 1 Table 2. A size between two rows gets the lower strength.
_RSA_ROWS = ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80))
_CURVE_STRENGTH = {"P-256": 128, "P-384": 192, "P-521": 256, "Curve25519": 128, "Ed25519": 128,
                   "Curve448": 224, "Ed448": 224, "brainpoolP256r1": 128, "brainpoolP384r1": 192,
                   "brainpoolP512r1": 256, "secp256r1": 128, "secp384r1": 192, "secp521r1": 256}
# A standalone algorithm (no endpoint or certificate around it) is judged by
# what it does.
STANDALONE_KIND = {"kem": "key-exchange", "key-agree": "key-exchange", "combiner": "key-exchange",
                   "signature": "public-key"}
# Regex for a parameter-set token (Python re and Rego RE2 read it the same way).
PQ_PARAM_TOKEN = {"SLH-DSA": r"^((?:SHA2-|SHAKE-)?[0-9]+[A-Za-z]?)(?:$|[ (])", "*": r"^([0-9]+)(?:$|[ (])"}
# Internal id of a component that has no bom-ref (its position in components).
NO_REF = "(component %d, no bom-ref)"
SUITE_KEX_PREFIX = {"TLS_ECDHE_": "ecdhe", "TLS_DHE_": "ffdhe", "TLS_RSA_": "rsa-kt"}


def _date(value):
    if isinstance(value, _dt.date):
        return value if not isinstance(value, _dt.datetime) else value.date()
    return _dt.date.fromisoformat(str(value)[:10])


def _props(obj):
    return {p.get("name", "")[len(PROP):]: p.get("value") for p in obj.get("properties", [])
            if str(p.get("name", "")).startswith(PROP)}


def _rsa_strength(bits):
    for size, strength in _RSA_ROWS:
        if bits and bits >= size:
            return strength
    return None


def _pq_family(family, name):
    """The post-quantum family of one algorithm, or None."""
    if family in PQ_FAMILIES:
        return family
    upper = str(name).upper()
    prefix = next((p for p in PQ_NAME_PREFIXES if upper.startswith(p)), None)
    return PQ_PREFIX_FAMILY.get(prefix, prefix)


def _param_token(family, text):
    """The parameter set named by `text` ("ML-KEM-768", "768", "SHA2-128s"), or None.
    It must end the text or be followed by a space or "(": "ML-KEM-768-ipd" (a draft) names none."""
    text = str(text).strip()
    if text.upper().startswith(family + "-"):
        text = text[len(family) + 1:]
    m = re.match(PQ_PARAM_TOKEN.get(family, PQ_PARAM_TOKEN["*"]), text)
    return m.group(1) if m else None


def _pq_param_problem(family, name, param):
    """Why the parameter set of a FIPS 203/204/205 algorithm cannot be accepted, or None."""
    spec = PQ_PARAM_SETS.get(family)
    if not spec:
        return None
    seen = []
    if str(name or "").upper().startswith(family + "-"):
        seen.append(_param_token(family, name))
    if param not in (None, ""):
        seen.append(_param_token(family, param))
    seen = [t for t in seen if t]
    sets = ", ".join("%s-%s" % (family, x) for x in spec["sets"])
    if not seen:
        return "the %s parameter set is not recorded (%s defines %s)" % (family, spec["standard"], sets)
    bad = [t for t in seen if t.upper() not in [x.upper() for x in spec["sets"]]]
    if bad:
        return "%s-%s is not a parameter set %s defines (%s)" % (family, bad[0], spec["standard"], sets)
    if len({t.upper() for t in seen}) > 1:
        return "the name and parameterSetIdentifier name different %s parameter sets" % family
    return None


def _alg_facts(name, props, parts=None):
    """Facts about one algorithm from its CycloneDX algorithmProperties.
    `parts`: facts of the algorithms a combiner combines."""
    family = props.get("algorithmFamily")
    primitive = props.get("primitive")
    curve = (props.get("ellipticCurve") or props.get("curve") or "").split("/")[-1] or None
    own = _pq_family(family, name)
    pq = own is not None
    hybrid = False
    # Profiles approve by pq_family, never by pq alone: "post-quantum" is not
    # "approved". A FIPS 203/204/205 family counts only with a valid parameter set.
    problems = set()
    problem = _pq_param_problem(own, name, props.get("parameterSetIdentifier"))
    if problem:
        problems.add(problem)
        own = None
    families = {own} if own else set()
    if primitive == "combiner" and parts is not None:
        deps_pq = [p["pq"] for p in parts]
        hybrid = any(deps_pq) and not all(deps_pq)
        pq = pq or any(deps_pq)
        families |= {p["pq_family"] for p in parts if p.get("pq_family")}
        problems.update(x for p in parts for x in p.get("_problems", ()))
    level = props.get("nistQuantumSecurityLevel")
    qv = None
    if pq:
        qv = False
    elif family in QV_FAMILIES or (level == 0 and primitive in ("signature", "key-agree", "pke", "kem")):
        qv = True
    elif primitive in ("signature", "key-agree", "pke"):
        qv = None  # public-key algorithm of unknown family: not assumed safe
    size = props.get("parameterSetIdentifier")
    try:
        size = int(size)
    except (TypeError, ValueError):
        size = None
    strength = props.get("classicalSecurityLevel")
    if strength is None and family and family.startswith("RS"):
        strength = _rsa_strength(size)
    if strength is None and name and str(name).upper().startswith("RSA-"):
        strength = _rsa_strength(size)
    if strength is None and curve:
        strength = _CURVE_STRENGTH.get(curve)
    return {"name": name, "family": family, "primitive": primitive, "curve": curve, "pq": pq,
            "pq_family": "+".join(sorted(families)) or None, "hybrid": hybrid, "quantum_vulnerable": qv,
            "size": size, "strength": strength,
            "param": props.get("parameterSetIdentifier"),
            "unknown_detail": "; ".join(sorted(problems)) or None, "_problems": sorted(problems)}


def _group_facts(group):
    """Facts for a TLS named group, from our registry (independent of the CBOM)."""
    key = TLS_GROUPS.get(str(group).lower())
    if not key:
        return {"name": group, "family": None, "pq": None, "hybrid": None, "quantum_vulnerable": None}
    spec = ALGORITHMS[key]
    if key in COMBINERS:
        parts = [_alg_facts(ALGORITHMS[p]["name"], ALGORITHMS[p]["props"]) for p in COMBINERS[key]]
        facts = _alg_facts(spec["name"], spec["props"], parts)
        facts["components"] = [p["name"] for p in parts]
    else:
        facts = _alg_facts(spec["name"], spec["props"])
    facts["name"] = group
    return facts


class _Uses:
    def __init__(self):
        self.items = {}

    def add(self, subject, kind, name, **facts):
        # A suite or group is judged once per TLS version it is used in.
        version = facts.get("version") if kind in ("tls-suite", "key-exchange") else None
        key = (subject, kind, str(name), version)
        if key not in self.items:
            use = {"subject": subject, "kind": kind, "name": name}
            use.update({k: v for k, v in facts.items() if v is not None})
            self.items[key] = use
        return self.items[key]


def extract_uses(bom):
    """Every judged use of cryptography in a CBOM, sorted."""
    # A component without a bom-ref is judged too, under a stable internal id.
    comps = {c.get("bom-ref") or NO_REF % i: c for i, c in enumerate(bom.get("components", []))}
    deps = {d["ref"]: d.get("dependsOn", []) for d in bom.get("dependencies", [])}
    uses = _Uses()
    reached = set()

    def alg(ref):
        comp = comps.get(ref) or {}
        props = (comp.get("cryptoProperties") or {}).get("algorithmProperties") or {}
        parts = None
        if props.get("primitive") == "combiner":
            parts = [alg(d) for d in deps.get(ref, []) if d in comps]
        reached.add(ref)
        return _alg_facts(comp.get("name"), props, parts)

    def protocol(subject, ref):
        reached.add(ref)
        pp = comps[ref]["cryptoProperties"].get("protocolProperties") or {}
        if pp.get("type") != "tls":
            uses.add(subject, "protocol", "%s %s" % (pp.get("type"), pp.get("version") or ""), version=pp.get("version"))
            return
        version = str(pp.get("version") or "")
        uses.add(subject, "tls-version", "TLS %s" % version, version=version)
        suites = pp.get("cipherSuites") or []
        grouped = False
        for s in suites:
            name = s.get("name") or "unnamed suite"
            uses.add(subject, "tls-suite", name, version=version)
            for a in s.get("algorithms") or []:
                reached.add(a)
            if s.get("tlsGroups") is not None:
                grouped = True
                for g in s["tlsGroups"]:
                    uses.add(subject, "key-exchange", g, version=version, source="TLS group", **_strip(_group_facts(g)))
            elif version != "1.3":
                kex = next((v for p, v in SUITE_KEX_PREFIX.items() if name.upper().startswith(p)), None)
                if kex == "ecdhe":
                    uses.add(subject, "key-exchange", "ECDHE (curve not recorded)", version=version, family="ECDH",
                             quantum_vulnerable=True, unknown_detail="the TLS 1.2 groups are not in the evidence")
                elif kex:
                    f = _alg_facts(ALGORITHMS[kex]["name"], ALGORITHMS[kex]["props"])
                    uses.add(subject, "key-exchange", f["name"], version=version, **_strip(f))
        if version == "1.3" and suites and not grouped:
            uses.add(subject, "key-exchange", "TLS 1.3 groups (not in the evidence)", version=version, unknown=True,
                     unknown_detail="the endpoint uses its built-in TLS groups, which the inventory does not record")

    def public_key(subject, ref, source):
        reached.add(ref)
        rcm = comps[ref]["cryptoProperties"].get("relatedCryptoMaterialProperties") or {}
        alg_ref = next((r["ref"] for r in rcm.get("relatedCryptographicAssets") or [] if r.get("type") == "algorithm"),
                       rcm.get("algorithmRef"))
        f = alg(alg_ref) if alg_ref in comps else {"name": comps[ref].get("name")}
        if rcm.get("size") and not f.get("size"):
            f["size"] = rcm["size"]
            if (f.get("name") or "").upper().startswith("RSA") and not f.get("strength"):
                f["strength"] = _rsa_strength(rcm["size"])
        uses.add(subject, "public-key", f.get("name") or "unknown key", source=source, **_strip(f))

    services = sorted(bom.get("services") or [], key=lambda s: s.get("bom-ref", ""))
    for svc in services:
        subject = svc.get("name") or svc.get("bom-ref")
        tls_versions = []
        for ref in sorted(deps.get(svc.get("bom-ref"), [])):
            comp = comps.get(ref)
            if not comp:
                continue
            at = (comp.get("cryptoProperties") or {}).get("assetType")
            if at == "protocol":
                pp = comp["cryptoProperties"].get("protocolProperties") or {}
                if pp.get("type") == "tls":
                    tls_versions.append(str(pp.get("version") or ""))
                protocol(subject, ref)
            elif at == "related-crypto-material":
                public_key(subject, ref, "service key")
        if tls_versions:
            uses.add(subject, "tls-support", "TLS 1.3 support", has_tls13="1.3" in tls_versions)
        p = _props(svc)
        if tls_versions or p.get("ssh-kex-offered"):
            detail = "yes"
        elif svc.get("group") == "image-signing":
            detail = "not applicable"  # trust roots, not a protocol endpoint
        else:
            detail = "no"
        uses.add(subject, "inventory", "inventory entry", has_purpose=bool(p.get("purpose") or svc.get("description")),
                 has_where_used=bool(p.get("where-used") or svc.get("endpoints")),
                 protocol_detail=detail, not_assessed=p.get("not-assessed"))

    for ref, comp in sorted(comps.items()):
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") != "certificate":
            continue
        reached.add(ref)
        cert = cp.get("certificateProperties") or {}
        subject = "certificate %s" % (comp.get("name") or ref)
        related = cert.get("relatedCryptographicAssets") or []
        sig = next((r["ref"] for r in related if r.get("type") == "algorithm"), cert.get("signatureAlgorithmRef"))
        key = next((r["ref"] for r in related if r.get("type") == "publicKey"), cert.get("subjectPublicKeyRef"))
        if sig in comps:
            f = alg(sig)
            uses.add(subject, "certificate-signature", f["name"], **_strip(f))
        else:
            uses.add(subject, "certificate-signature", "signature algorithm not recorded", unknown=True,
                     unknown_detail="the certificate does not name its signature algorithm")
        if key in comps:
            public_key(subject, key, "certificate")

    # What nothing above judged (vendor CBOMs without services or
    # certificates). A component is covered when something judged reaches
    # it: through dependencies, related assets or cipher suite algorithms.
    graph = _graph(bom, comps, deps)
    covered = _closure(graph, [s.get("bom-ref") for s in services] + sorted(reached))
    for ref, comp in sorted(comps.items()):
        cp = comp.get("cryptoProperties") or {}
        rcm = cp.get("relatedCryptoMaterialProperties") or {}
        if cp.get("assetType") == "related-crypto-material" and rcm.get("type") == "public-key" and ref not in covered:
            public_key("key %s" % (comp.get("name") or ref), ref, "standalone key")
    covered = _closure(graph, sorted(covered | reached))
    for ref, comp in sorted(comps.items()):
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") == "algorithm" and ref not in covered:
            f = alg(ref)
            kind = STANDALONE_KIND.get(f.get("primitive"), "algorithm")
            uses.add("algorithm %s" % (comp.get("name") or ref), kind, f["name"], source="standalone algorithm",
                     **_strip(f))
    return sorted(uses.items.values(), key=lambda u: (u["subject"], u["kind"], str(u["name"]), u.get("version") or ""))


def _graph(bom, comps, deps):
    """ref -> refs it points to (dependencies, related assets, suite algorithms)."""
    graph = {r: set(d) for r, d in deps.items()}
    for r, c in comps.items():
        for section in (c.get("cryptoProperties") or {}).values():
            if isinstance(section, dict):
                graph.setdefault(r, set()).update(x.get("ref") for x in section.get("relatedCryptographicAssets") or [])
                graph[r].update(a for su in section.get("cipherSuites") or [] for a in su.get("algorithms") or [])
    return graph


def _closure(graph, roots):
    seen, stack = set(), [r for r in roots if r]
    while stack:
        r = stack.pop()
        if r not in seen:
            seen.add(r)
            stack += [x for x in graph.get(r, ()) if x]
    return seen


def _strip(facts):
    return {k: v for k, v in facts.items() if k not in ("name", "_problems")}


def _matches(match, use):
    for key, want in match.items():
        if key.endswith("_lt") or key.endswith("_gte"):
            field, op = key.rsplit("_", 1)
            have = use.get(field)
            if not isinstance(have, (int, float)):
                return False
            if op == "lt" and not have < want:
                return False
            if op == "gte" and not have >= want:
                return False
            continue
        have = use.get(key)
        if isinstance(want, bool) or want is None:
            if have is not want and not (want is False and have is None and key in ("unknown",)):
                return False
            continue
        options = want if isinstance(want, list) else [want]
        if have is None:
            return False
        if not any(fnmatch.fnmatchcase(str(have).lower(), str(o).lower()) for o in options):
            return False
    return True


def _sentence(text):
    text = " ".join(str(text).split())
    return text[0].upper() + text[1:] + ("" if text.endswith(".") else ".")


def _timeline(verdicts, on):
    """(verdict now, next change or None) from a rule's verdict list."""
    current, upcoming = None, None
    for v in sorted(verdicts, key=lambda x: str(x.get("from") or "")):
        start = _date(v["from"]) if v.get("from") else None
        if start is None or start <= on:
            current = v
        elif upcoming is None:
            upcoming = v
    return current, upcoming


def judge(profile, uses, on):
    """Verdicts for every use under one profile, as of date `on`."""
    on = _date(on)
    labels = profile.get("labels") or {}
    kinds = set(profile.get("kinds") or [])
    results = []
    for use in uses:
        if kinds and use["kind"] not in kinds:
            continue  # outside what this profile judges
        rule = next((r for r in profile.get("rules", [])
                     if (not use.get("unknown") or (r.get("match") or {}).get("unknown") is True)
                     and _matches(r.get("match") or {}, use)), None)
        res = {"subject": use["subject"], "kind": use["kind"], "name": use["name"]}
        if use["kind"] in ("tls-suite", "key-exchange") and use.get("version"):
            res["version"] = use["version"]
        if rule is None:
            if use.get("unknown"):
                res.update(verdict="unknown", note=_sentence(use.get("unknown_detail") or "Evidence missing"))
            else:
                res.update(verdict="not_judged", note="no rule in this profile covers this use")
        else:
            now, nxt = _timeline(rule["verdicts"], on)
            verdict = now["verdict"] if now else "not_judged"
            res.update(verdict=verdict, rule=rule.get("id"), ref=rule.get("ref"),
                       note=" ".join(_sentence(x) for x in (now.get("note") if now else None, rule.get("note"),
                                                            use.get("unknown_detail")) if x) or None)
            if nxt:
                res["next"] = {"date": str(nxt["from"]), "verdict": nxt["verdict"],
                               "label": labels.get(nxt["verdict"], nxt["verdict"])}
        res["label"] = labels.get(res["verdict"], res["verdict"].replace("_", " "))
        results.append(res)
    results.sort(key=lambda r: (VERDICTS.index(r["verdict"]), r["subject"], r["kind"], str(r["name"]),
                                r.get("version") or ""))
    summary = {v: sum(1 for r in results if r["verdict"] == v) for v in VERDICTS}
    worst = next((v for v in VERDICTS if summary[v]), "not_judged")
    upcoming = sorted({(r["next"]["date"], r["next"]["verdict"]) for r in results if r.get("next")})
    return {
        "id": profile["id"], "title": profile["title"], "binding": profile.get("binding"),
        "applies_to": profile.get("applies_to"), "documents": profile.get("documents", []),
        "assessed_on": on.isoformat(), "labels": {v: labels.get(v, v.replace("_", " ")) for v in VERDICTS},
        "summary": summary, "worst": worst,
        "upcoming": [{"date": d, "verdict": v, "label": labels.get(v, v), "count": sum(
            1 for r in results if r.get("next") and (r["next"]["date"], r["next"]["verdict"]) == (d, v))}
            for d, v in upcoming],
        "manual": profile.get("manual", []),
        "groups": _group(results),
        "results": results,
    }


def _group(results):
    """One row per (verdict, kind, name, rule): what the reports show."""
    rows = {}
    for r in results:
        key = (r["verdict"], r["kind"], str(r["name"]), r.get("rule") or "")
        row = rows.setdefault(key, {k: r.get(k) for k in ("verdict", "label", "kind", "name", "rule", "ref", "note",
                                                          "next")})
        row.setdefault("subjects", []).append(r["subject"])
    out = list(rows.values())
    for row in out:
        row["uses"] = len(row["subjects"])  # one per subject and TLS version
        row["subjects"] = sorted(set(row["subjects"]))
        row["count"] = len(row["subjects"])
    out.sort(key=lambda g: (VERDICTS.index(g["verdict"]), g["kind"], str(g["name"])))
    return out


def evaluate_profiles(bom, profiles, selected, on):
    """Judge the CBOM under each selected profile id, in the order given."""
    by_id = {p["id"]: p for p in profiles}
    unknown = [s for s in selected if s not in by_id]
    if unknown:
        raise ValueError("unknown profile(s): %s. Valid: %s" % (", ".join(unknown), ", ".join(sorted(by_id))))
    uses = extract_uses(bom)
    return [judge(by_id[s], uses, on) for s in selected]


def validate_profile(profile):
    """Problems with a profile definition (empty list = valid)."""
    problems = []
    for key in ("id", "title", "binding", "applies_to", "documents", "rules"):
        if not profile.get(key):
            problems.append("missing %s" % key)
    for doc in profile.get("documents") or []:
        for key in ("name", "version", "url", "checked"):
            if not doc.get(key):
                problems.append("document %s: missing %s" % (doc.get("name"), key))
    kinds = {"tls-version", "tls-support", "tls-suite", "key-exchange", "certificate-signature", "public-key",
             "algorithm", "inventory", "protocol"}
    for k in profile.get("kinds") or []:
        if k not in kinds:
            problems.append("kinds: unknown kind %r" % k)
    for i, rule in enumerate(profile.get("rules") or []):
        where = "rule %s" % (rule.get("id") or i)
        rk = (rule.get("match") or {}).get("kind")
        if not rk or any(k not in kinds for k in (rk if isinstance(rk, list) else [rk])):
            problems.append("%s: match.kind must be one of %s" % (where, ", ".join(sorted(kinds))))
        if not rule.get("ref"):
            problems.append("%s: missing ref (the section of the source document)" % where)
        if not rule.get("verdicts"):
            problems.append("%s: missing verdicts" % where)
        for v in rule.get("verdicts") or []:
            if v.get("verdict") not in VERDICTS or v.get("verdict") == "not_judged":
                problems.append("%s: verdict %r is not one of allowed, deprecated, disallowed, unknown"
                                % (where, v.get("verdict")))
            if v.get("from"):
                try:
                    _date(v["from"])
                except ValueError:
                    problems.append("%s: bad date %r" % (where, v["from"]))
    return problems
