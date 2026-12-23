#!/usr/bin/env python3
"""Write policy/data.json for the Rego policy, from the Python sources.

The Rego policy (policy/ocp_pqc/profiles.rego) judges a CBOM the same way
plugins/plugin_utils/profiles.py does. It reads the profiles and the
algorithm facts from this file, so both use one source.

Usage: .venv/bin/python scripts/gen-policy-data.py [--check]
  --check  exit 1 if policy/data.json is not current (CI)
"""
import datetime
import glob
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "collections"))
from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils import cbom, profiles  # noqa: E402

PROFILES = ROOT / "collections/ansible_collections/v1k0d3n/ocp_pqc/roles/assess/files/profiles"
DEFAULTS = ROOT / "collections/ansible_collections/v1k0d3n/ocp_pqc/roles/assess/defaults/main.yml"
OUT = ROOT / "policy/data.json"


def _jsonable(obj):
    if isinstance(obj, (datetime.date, datetime.datetime)):
        return obj.isoformat()[:10]
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_jsonable(v) for v in obj]
    return obj


def check(defs):
    """Problems that would make the Rego policy and profiles.py disagree."""
    problems, ids = [], set()
    for p in defs:
        problems += ["%s: %s" % (p.get("id"), x) for x in profiles.validate_profile(p)]
        if p.get("id") in ids:
            problems.append("%s: duplicate profile id" % p["id"])
        ids.add(p.get("id"))
        for rule in p.get("rules") or []:
            for key, want in (rule.get("match") or {}).items():
                for opt in want if isinstance(want, list) else [want]:
                    # Rego glob.match and fnmatch agree on * and ? only.
                    if isinstance(opt, str) and set(opt) & set("[]{}\\"):
                        problems.append("%s rule %s: %s pattern %r: use only * and ? wildcards"
                                        % (p["id"], rule.get("id"), key, opt))
    return problems


def build():
    groups = {}
    for name in sorted(cbom.TLS_GROUPS):
        facts = profiles._strip(profiles._group_facts(name))
        groups[name] = {k: v for k, v in facts.items() if v is not None}
    kex = {}
    for key in sorted(set(profiles.SUITE_KEX_PREFIX.values()) - {"ecdhe"}):
        f = profiles._alg_facts(cbom.ALGORITHMS[key]["name"], cbom.ALGORITHMS[key]["props"])
        kex[key] = {k: v for k, v in f.items() if v is not None and k != "_problems"}
    defs = [_jsonable(yaml.safe_load(open(f))) for f in sorted(glob.glob(str(PROFILES / "*.yml")))]
    problems = check(defs)
    if problems:
        raise SystemExit("profiles not usable by the Rego policy:\n  " + "\n  ".join(problems))
    default_ids = yaml.safe_load(open(DEFAULTS))["pqc_profiles"]
    return {"ocp_pqc_registry": {
        "generated_from": "scripts/gen-policy-data.py (do not edit by hand)",
        "prop_prefix": cbom.PROP,
        "verdicts": list(profiles.VERDICTS),
        "pq_families": sorted(profiles.PQ_FAMILIES),
        "qv_families": sorted(profiles.QV_FAMILIES),
        "pq_name_prefixes": list(profiles.PQ_NAME_PREFIXES),
        "pq_prefix_family": profiles.PQ_PREFIX_FAMILY,
        "pq_param_sets": profiles.PQ_PARAM_SETS,
        "pq_param_token": profiles.PQ_PARAM_TOKEN,
        "no_ref": profiles.NO_REF,
        "rsa_rows": [list(r) for r in profiles._RSA_ROWS],
        "curve_strength": profiles._CURVE_STRENGTH,
        "standalone_kind": profiles.STANDALONE_KIND,
        "suite_kex_prefix": profiles.SUITE_KEX_PREFIX,
        "groups": groups,
        "kex_facts": kex,
        "profiles": defs,
        "default_profiles": default_ids,
    }}


def main():
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print("policy/data.json is out of date: run .venv/bin/python scripts/gen-policy-data.py")
            return 1
        print("policy/data.json: current")
        return 0
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(text)
    print("wrote", OUT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
