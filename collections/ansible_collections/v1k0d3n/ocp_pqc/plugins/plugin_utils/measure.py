# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-compliance
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Choose what the opt-in measurement connects to, and fold its results into the facts.

One node per MachineConfigPool (a Ready node whose running config belongs
to that pool) is measured for sshd and the kubelet. Control-plane
endpoints are measured on one Ready control-plane node. Routers are
measured through a host name under each IngressController's domain that
no route uses, so the router answers itself. The OAuth server is measured
through the host name the cluster reports for it.

Addresses are used to connect and are never written to the facts or the
reports: results name the node and port only.
"""
from __future__ import annotations

# Control-plane endpoints on the node network (host ports).
CONTROL_PLANE_PORTS = {"kube-apiserver": 6443, "etcd": 2379, "kube-controller-manager": 10257,
                       "kube-scheduler": 10259}
# These run on the pod network: not reachable from outside the cluster.
POD_NETWORK = {"openshift-apiserver", "oauth-apiserver"}
KUBELET_PORT = 10250
SSH_PORT = 22
ROUTER_PROBE_LABEL = "ocp-pqc-measure-no-route"
CURRENT_CONFIG = "machineconfiguration.openshift.io/currentConfig"


def _get(obj, *path, default=None):
    for p in path:
        if not isinstance(obj, dict):
            return default
        obj = obj.get(p)
    return default if obj is None else obj


def _ready(node):
    return any(c.get("type") == "Ready" and c.get("status") == "True"
               for c in _get(node, "status", "conditions", default=[]))


def _address(node, overrides):
    name = _get(node, "metadata", "name")
    if name in (overrides or {}):
        return overrides[name]
    for a in _get(node, "status", "addresses", default=[]):
        if a.get("type") == "InternalIP" and a.get("address"):
            return a["address"]
    return None


def _roles(node):
    return {k.split("/", 1)[1] for k in _get(node, "metadata", "labels", default={})
            if k.startswith("node-role.kubernetes.io/")}


def _pick(nodes, predicate):
    """First Ready node (by name) that matches, or None and why."""
    matches = sorted((n for n in nodes if predicate(n)), key=lambda n: _get(n, "metadata", "name") or "")
    if not matches:
        return None, "no node"
    ready = [n for n in matches if _ready(n)]
    if not ready:
        return None, "no Ready node"
    return ready[0], None


def build_targets(nodes, ingress_config, facts, surfaces, overrides=None, tls=True, ssh=True):
    """Return {'targets': [...], 'skipped': {...}, 'failed': {...}, 'labels': {}}.

    skipped: nothing to measure (not applicable): a pool with no machines,
    an endpoint on the pod network. failed: should be measured but cannot be
    targeted; reported as a failed measurement, never as not applicable.

    nodes: Node objects (k8s_info resources), or None when unreadable.
    ingress_config: the cluster Ingress config object, or None.
    """
    out = {"targets": [], "skipped": {"tls": {}, "ssh": {}}, "failed": {"tls": {}, "ssh": {}}, "labels": {}}

    def add(tid, kind, host, port, label, sni=None):
        out["targets"].append({"id": tid, "kind": kind, "host": host, "port": port, "sni": sni})
        out["labels"][tid] = label

    surface_names = [s["surface"] for s in surfaces or [] if s.get("kind") in ("control-plane", "ingress", "kubelet")]
    pools = facts.get("pools") or []

    def node_target(tid, kind, node, why, port, label_what):
        if node is None:
            return "%s: %s" % (label_what, why)
        addr = _address(node, overrides)
        if not addr:
            return "%s: node %s has no InternalIP address" % (label_what, _get(node, "metadata", "name"))
        add(tid, kind, addr, port, "node %s port %d" % (_get(node, "metadata", "name"), port))
        return None

    if nodes is None:
        reason = "node list unreadable"
        for name in surface_names:
            if name not in POD_NETWORK and not name.startswith("ingress"):
                out["failed"]["tls"][name] = reason
        for p in pools:
            out["failed"]["ssh"][p["name"]] = reason
        nodes = []

    def in_pool(pool):
        prefix = "rendered-%s-" % pool
        return lambda n: (_get(n, "metadata", "annotations", CURRENT_CONFIG) or "").startswith(prefix)

    for pool in pools:
        name = pool["name"]
        if pool.get("machine_count") == 0:
            if tls and "kubelet/%s" % name in surface_names:
                out["skipped"]["tls"]["kubelet/%s" % name] = "pool has no machines"
            if ssh:
                out["skipped"]["ssh"][name] = "pool has no machines"
            continue
        node, why = _pick(nodes, in_pool(name)) if nodes else (None, None)
        if nodes and node is None:
            why = "%s runs this pool's configuration" % why
        if tls and "kubelet/%s" % name in surface_names and nodes:
            skip = node_target("tls:kubelet/%s" % name, "tls", node, why, KUBELET_PORT, "kubelet")
            if skip:
                out["failed"]["tls"]["kubelet/%s" % name] = skip
        if ssh and nodes:
            skip = node_target("ssh:%s" % name, "ssh", node, why, SSH_PORT, "sshd")
            if skip:
                out["failed"]["ssh"][name] = skip

    if tls:
        cp, why = (_pick(nodes, lambda n: _roles(n) & {"master", "control-plane"}) if nodes else (None, None))
        for name in surface_names:
            if name in POD_NETWORK:
                out["skipped"]["tls"][name] = "runs on the pod network; not reachable from outside the cluster"
            elif name in CONTROL_PLANE_PORTS and nodes:
                skip = node_target("tls:%s" % name, "tls", cp, (why or "") + " in the control plane",
                                   CONTROL_PLANE_PORTS[name], name)
                if skip:
                    out["failed"]["tls"][name] = skip
        for ic in facts.get("ingresscontrollers") or []:
            surface = "ingress/%s" % ic["name"]
            if surface not in surface_names:
                continue
            if not ic.get("domain"):
                out["failed"]["tls"][surface] = "IngressController reports no domain"
                continue
            host = "%s.%s" % (ROUTER_PROBE_LABEL, ic["domain"])
            add("tls:%s" % surface, "tls", host, 443, "router %s port 443 (a host name no route uses)" % ic["name"],
                sni=host)
        if "oauth-server" in surface_names:
            hosts = [h for r in _get(ingress_config, "status", "componentRoutes", default=[])
                     if r.get("name") == "oauth-openshift" and r.get("namespace") == "openshift-authentication"
                     for h in r.get("currentHostnames") or []]
            if hosts:
                add("tls:oauth-server", "tls", hosts[0], 443, "OAuth route port 443", sni=hosts[0])
            else:
                out["failed"]["tls"]["oauth-server"] = (
                    "the cluster Ingress config does not report the OAuth host name (status.componentRoutes)")
    return out


def merge(facts, plan, results, measured_at, tls=True, ssh=True):
    """facts with 'measurements' added from the probe results. No addresses kept."""
    meas = {"measured_at": measured_at, "from": "the Ansible controller", "tls": {}, "ssh": {}}
    for t in plan["targets"]:
        r = dict(results.get(t["id"]) or {"error": "no result"})
        r.pop("unreachable", None)
        label = plan["labels"][t["id"]]
        if t["kind"] == "tls":
            r.update(target=label, measured_at=measured_at)
            meas["tls"][t["id"][4:]] = r
        else:
            node = label.split()[1]
            entry = {"node": node, "target": label, "measured_at": measured_at}
            if r.get("error"):
                entry["error"] = r["error"]
            else:
                keys = ("kex", "host_key_algorithms", "ciphers_c2s", "ciphers_s2c", "macs_c2s", "macs_s2c",
                        "server_version")
                entry.update({k: r.get(k) for k in keys})
            meas["ssh"][t["id"][4:]] = entry
    for kind in ("tls", "ssh"):
        for name, why in plan["skipped"][kind].items():
            meas[kind].setdefault(name, {"skipped": why})
        for name, why in plan["failed"][kind].items():
            meas[kind].setdefault(name, {"error": "not measured: %s" % why, "measured_at": measured_at})
    if not tls:
        meas.pop("tls")
    if not ssh:
        meas.pop("ssh")
    return dict(facts, measurements=meas)


def plan_lines(plan):
    """What will be measured, for the run log."""
    lines = ["Measuring from this controller (read-only: no login, no completed handshake):"]
    lines += ["  %s: %s" % (t["id"], plan["labels"][t["id"]]) for t in plan["targets"]]
    lines.append("Each TLS endpoint gets up to 26 short connections, each sshd one. Servers may log them.")
    for kind in ("tls", "ssh"):
        lines += ["  not measured: %s:%s (%s)" % (kind, n, why) for n, why in sorted(plan["skipped"][kind].items())]
        lines += ["  CANNOT MEASURE %s:%s (%s)" % (kind, n, why) for n, why in sorted(plan["failed"][kind].items())]
    return lines


def _accepted(r, key):
    return sorted(g for g, ok in (r.get(key) or {}).items() if ok is True)


def result_lines(measurements):
    """One line per measured endpoint, for the run log."""
    lines = []
    for kind in ("tls", "ssh"):
        for name, r in sorted((measurements.get(kind) or {}).items()):
            label = name if kind == "tls" else "sshd/%s" % name
            if r.get("skipped"):
                lines.append("%s: not measured (%s)" % (label, r["skipped"]))
            elif r.get("error"):
                lines.append("%s: NOT MEASURED (%s)" % (label, r["error"]))
            elif kind == "ssh":
                lines.append("%s: key exchange %s" % (label, ", ".join(
                    k for k in r.get("kex") or [] if not k.startswith(("ext-info", "kex-strict")))))
            else:
                text = "%s: %s" % (label, ", ".join(v for v, ok in (r.get("versions") or {}).items() if ok)
                                   or "no version accepted")
                if _accepted(r, "groups_tls13"):
                    text += "; TLS 1.3 groups %s" % ", ".join(_accepted(r, "groups_tls13"))
                if _accepted(r, "groups_tls12"):
                    text += "; TLS 1.2 groups %s" % ", ".join(_accepted(r, "groups_tls12"))
                if r.get("inconclusive"):
                    text += "; %d probe(s) inconclusive" % len(r["inconclusive"])
                lines.append(text)
    return lines
