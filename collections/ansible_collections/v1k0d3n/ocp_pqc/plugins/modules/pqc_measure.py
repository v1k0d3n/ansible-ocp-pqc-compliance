#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-compliance
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: pqc_measure
short_description: Read what TLS and SSH servers offer, without logging in
description:
  - For each TLS target, sends ClientHello messages and reads only the server's first answer, to learn which
    TLS versions and key exchange groups it accepts. No key is exchanged and no handshake is completed.
  - For each SSH target, reads the server's version line and its KEXINIT message (sent before any
    authentication), then closes the connection.
  - Changes nothing on the servers. Servers may log each connection as a failed or incomplete handshake.
  - Runs where the task runs (the Ansible controller or execution environment), which must reach the targets.
version_added: "0.2.0"
author: ansible-ocp-pqc-compliance contributors (@v1k0d3n)
options:
  targets:
    description: Servers to read.
    type: list
    elements: dict
    required: true
    suboptions:
      id:
        description: Name for the result.
        type: str
        required: true
      kind:
        description: Protocol to read.
        type: str
        required: true
        choices: [tls, ssh]
      host:
        description: Address or host name to connect to.
        type: str
        required: true
      port:
        description: TCP port.
        type: int
        required: true
      sni:
        description: TLS server name to send (TLS only).
        type: str
  timeout:
    description: Seconds to wait for each connection and each answer.
    type: float
    default: 5.0
  pause:
    description: Seconds to wait between connections.
    type: float
    default: 0.1
notes:
  - Check mode is supported and runs the same reads (nothing is changed either way).
"""

EXAMPLES = r"""
- name: Read what the API server and one node's sshd offer
  v1k0d3n.ocp_pqc.pqc_measure:
    targets:
      - {id: "tls:kube-apiserver", kind: tls, host: 192.0.2.10, port: 6443}
      - {id: "ssh:master", kind: ssh, host: 192.0.2.10, port: 22}
  register: measurement
"""

RETURN = r"""
measured:
  description:
    - Per target id. TLS results hold versions, groups_tls13, groups_tls12 (true accepted, false refused,
      null inconclusive), chosen_tls13, tls12_auth, inconclusive, probes and error.
    - SSH results hold server_version, kex, host_key_algorithms, cipher and MAC lists, or error.
  returned: always
  type: dict
"""

import time

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.v1k0d3n.ocp_pqc.plugins.module_utils.pqc_probe import probe_ssh, probe_tls


def main():
    module = AnsibleModule(
        argument_spec=dict(
            targets=dict(type="list", elements="dict", required=True, options=dict(
                id=dict(type="str", required=True),
                kind=dict(type="str", required=True, choices=["tls", "ssh"]),
                host=dict(type="str", required=True),
                port=dict(type="int", required=True),
                sni=dict(type="str"),
            )),
            timeout=dict(type="float", default=5.0),
            pause=dict(type="float", default=0.1),
        ),
        supports_check_mode=True,
    )
    p = module.params
    if p["timeout"] <= 0 or p["timeout"] > 60 or p["pause"] < 0 or p["pause"] > 10:
        module.fail_json(msg="timeout must be in (0, 60] and pause in [0, 10] seconds")
    results = {}
    for i, t in enumerate(p["targets"]):
        if not 0 < t["port"] < 65536:
            module.fail_json(msg="bad port for %s" % t["id"])
        if i:
            time.sleep(p["pause"])
        if t["kind"] == "tls":
            results[t["id"]] = probe_tls(t["host"], t["port"], sni=t.get("sni"), timeout=p["timeout"],
                                         pause=p["pause"])
        else:
            results[t["id"]] = probe_ssh(t["host"], t["port"], timeout=p["timeout"])
    # Not named "results": ansible-core up to 2.18 renames that key in a
    # module's return, and the role would then read nothing.
    module.exit_json(changed=False, measured=results)


if __name__ == "__main__":
    main()
