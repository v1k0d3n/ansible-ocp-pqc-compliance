# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-compliance
# Apache License 2.0 (see LICENSE)
"""Filters that expose the assessment engine (plugins/plugin_utils/pqc.py)."""
from __future__ import annotations

DOCUMENTATION = r"""
name: pqc_build_facts
short_description: Build PQC assessment facts from raw k8s_info results
description:
  - See the module docstring of plugins/plugin_utils/pqc.py.
  - Also provides pqc_evaluate, pqc_summarize, pqc_compare, pqc_surfaces, pqc_classify_cipher, pqc_cbom,
    pqc_profiles_evaluate, pqc_profile_problems, pqc_cbom_problems, pqc_measure_targets,
    pqc_measure_merge, pqc_measure_plan_lines and
    pqc_measure_result_lines.
positional: _input
options:
  _input:
    description: Mapping of source id to registered k8s_info result.
    type: dict
    required: true
"""

import re

from ansible.errors import AnsibleFilterError

from ansible_collections.v1k0d3n.ocp_pqc.plugins.plugin_utils import cbom, measure, pqc, profiles


def _wrap(fn):
    def inner(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            raise AnsibleFilterError("%s: %s" % (fn.__name__, exc))
    inner.__name__ = fn.__name__
    return inner


def pqc_build_facts(raw, bundles=None, collected_at=None):
    return pqc.build_facts(raw, bundles=bundles, collected_at=collected_at)


def pqc_evaluate(facts, catalog, platform, settings=None, exceptions=None, now=None):
    return pqc.evaluate(facts, catalog, platform, settings=settings, exceptions=exceptions, now=now)


def pqc_summarize(findings):
    return pqc.summarize(findings)


def pqc_compare(before, after):
    return pqc.compare(before, after)


def pqc_surfaces(facts, platform):
    return pqc.surfaces(facts, platform)


def pqc_classify_cipher(name):
    return pqc.classify_cipher(name)


def pqc_cbom(facts, platform, tool_version, surfaces):
    """CycloneDX 1.7 CBOM (dict) from the facts and their TLS surfaces."""
    return cbom.build_cbom(facts, platform=platform, tool_version=tool_version, surfaces=surfaces)


def pqc_profiles_evaluate(bom, definitions, selected, on):
    """Judge a CBOM under each selected dated profile, as of date `on` (YYYY-MM-DD)."""
    return profiles.evaluate_profiles(bom, definitions, selected, on)


def pqc_profile_problems(definition):
    """Problems with a profile definition (empty list = valid)."""
    return profiles.validate_profile(definition)


def pqc_measure_targets(nodes, ingress_config, facts, surfaces, overrides=None, tls=True, ssh=True):
    """What the opt-in measurement connects to (see plugin_utils/measure.py)."""
    return measure.build_targets(nodes, ingress_config, facts, surfaces, overrides, tls, ssh)


def pqc_measure_merge(facts, plan, results, measured_at, tls=True, ssh=True):
    """Facts with the measurement results added (no addresses kept)."""
    return measure.merge(facts, plan, results, measured_at, tls, ssh)


def pqc_measure_plan_lines(plan):
    """What the measurement will connect to, as log lines."""
    return measure.plan_lines(plan)


def pqc_measure_result_lines(measurements):
    """One log line per measured endpoint."""
    return measure.result_lines(measurements)


def pqc_cbom_problems(bom):
    """bom-ref problems in a CBOM (the schema does not check them)."""
    return cbom.check_refs(bom)


def pqc_deadlines(catalog, control_ids):
    return pqc.deadlines(catalog, control_ids)


def pqc_access_line(item):
    """One missing permission, with the oc command that checks it by hand."""
    res = item["resource"] + ("." + item["group"] if item.get("group") else "")
    res += ("/" + item["name"]) if item.get("name") else ""
    ns = (" -n " + item["namespace"]) if item.get("namespace") else ""
    return "  %s %s%s  (%s)   check: oc auth can-i %s %s%s" % (
        item["verb"], res, ns, item.get("why", ""), item["verb"], res, ns)


def _crash_cause(result):
    """What made a module crash, from its output: the API status when there
    is one ("401 Reason: Unauthorized"), else the last line. Not the whole
    traceback: its line numbers would be read as status codes."""
    out = "\n".join(str(result.get(key) or "") for key in ("module_stderr", "module_stdout", "exception"))
    api = re.search(r"\((\d{3})\)\s+Reason: ([^\n]+)", out)
    if api:
        return "%s Reason: %s" % (api.group(1), api.group(2).strip())
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return lines[-1] if lines else "the module failed and printed nothing"


def pqc_login_problem(result):
    """One sentence on why the SelfSubjectReview failed, from the registered
    result. No traceback, no response headers. Same wording as
    ansible-ocp-pqc-remediate (access_check_login_problem)."""
    result = result or {}
    text = str(result.get("msg") or "no response")
    # A module that crashed says only "MODULE FAILURE": the cause is in its output.
    if "MODULE FAILURE" in text:
        text = _crash_cause(result)
    text = " ".join(text.split())
    # The API answers with a JSON Status: keep its message, drop the rest.
    status = re.search(r'"message":"((?:[^"\\]|\\.)*)"', text)
    if status:
        text = status.group(1).replace('\\"', '"')
    low = text.lower()
    if "system:anonymous" in low:
        return "You are not logged in to the cluster: the login holds no token (the API sees system:anonymous)."
    if "401" in low or "unauthorized" in low:
        return "You are not logged in to the cluster, or the login has expired (401 Unauthorized)."
    if "no configuration found" in low or "invalid kube-config" in low:
        return "No cluster login was found (no kubeconfig)."
    if "certificate_verify_failed" in low or "certificate verify failed" in low:
        return "The certificate of the cluster API could not be verified."
    if any(word in low for word in ("max retries", "refused", "timed out", "timeout", "not known", "nodename nor servname",
                                    "failed to establish", "unreachable", "no route")):
        return "The cluster API did not answer (VPN, network or API address?)."
    return "The cluster API cannot be used: %s." % text[:300].rstrip(".")


def _csv_safe(text):
    """Neutralize spreadsheet formulas: a cell starting with = + - @ tab or CR
    is prefixed with ' so Excel and LibreOffice show it as text."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def pqc_csv_row(values):
    """Quote a list of values as one CSV line (RFC 4180), formula-safe."""
    import csv
    import io
    buf = io.StringIO()
    csv.writer(buf, lineterminator="").writerow(
        [_csv_safe("" if v is None else (", ".join(map(str, v)) if isinstance(v, (list, tuple)) else str(v)))
         for v in values])
    return buf.getvalue()


def pqc_manifest_entry(text, name):
    """SHA-256 recorded for `name` in a sha256sum-format manifest, or '' if absent."""
    for line in str(text or "").splitlines():
        digest, sep, fname = line.partition("  ")
        if sep and fname.lstrip("*") == name and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            return digest
    return ""


class FilterModule(object):
    def filters(self):
        return {f.__name__: _wrap(f) for f in (
            pqc_build_facts, pqc_evaluate, pqc_summarize, pqc_compare, pqc_surfaces, pqc_classify_cipher,
            pqc_access_line, pqc_login_problem, pqc_csv_row, pqc_deadlines, pqc_manifest_entry, pqc_cbom,
            pqc_profiles_evaluate, pqc_profile_problems, pqc_cbom_problems, pqc_measure_targets,
            pqc_measure_merge, pqc_measure_plan_lines, pqc_measure_result_lines)}
