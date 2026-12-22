#!/usr/bin/env python3
"""Check a CycloneDX 1.7 CBOM offline: the official JSON schema, then bom-refs.

Usage: .venv/bin/python scripts/validate-cbom.py reports/<run>/cbom.json [...]
       (or: just validate-cbom <run>)

The schema check needs cyclonedx-python-lib[json-validation] (installed by
scripts/setup.sh --dev). It bundles the schemas, so no network is used.
Exit code: 0 valid, 1 invalid, 2 usage or missing validator.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collections"))
from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils.cbom import SPEC_VERSION, check_refs  # noqa: E402

try:
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
except ImportError:
    print("validate-cbom: the schema validator is not installed. Run: scripts/setup.sh --dev", file=sys.stderr)
    sys.exit(2)


def main(paths):
    if not paths:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    validator = JsonStrictValidator(SchemaVersion.V1_7)
    rc = 0
    for path in paths:
        text = Path(path).read_text(encoding="utf-8")
        problems = [str(e) for e in validator.validate_str(text, all_errors=True) or []]
        if not problems:
            bom = json.loads(text)
            if bom.get("specVersion") != SPEC_VERSION:
                problems.append("specVersion is %r, expected %r" % (bom.get("specVersion"), SPEC_VERSION))
            problems += check_refs(bom)
        if problems:
            rc = 1
            print("INVALID %s" % path)
            for p in problems:
                print("  - %s" % p)
        else:
            print("valid CycloneDX %s: %s" % (SPEC_VERSION, path))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
