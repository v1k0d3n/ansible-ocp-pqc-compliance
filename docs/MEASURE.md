# Measure what endpoints accept (opt-in)

A normal audit only reads the Kubernetes API. Some things are not in the
API: the TLS groups a server accepts, and what sshd offers. The measurement
connects to each endpoint and reads its answer.

What it does:

- TLS: sends ClientHello messages and reads the server's first reply. It
  learns which TLS versions and key exchange groups the server accepts.
- SSH: reads the server's version line and its list of algorithms. The
  server sends these before any login.

What it does not do:

- It does not log in, send credentials or complete a handshake.
- It does not read certificates or change anything.

## Before you start

1. The machine running the audit must reach the nodes and the router:

   | Port | Endpoint | Node |
   |---|---|---|
   | 22 | sshd | one Ready node per MachineConfigPool |
   | 10250 | kubelet | same node |
   | 6443, 2379, 10257, 10259 | API server, etcd, controller manager, scheduler | one Ready control-plane node |
   | 443 | router, OAuth server | through each IngressController's domain |

2. Check reach from that machine (replace the address):

   ```sh
   for p in 22 2379 6443 10250 10257 10259; do nc -z -w 3 <node-ip> $p && echo "$p open"; done
   ```

3. Tell your security team. Each server may log these connections as failed
   handshakes: up to 26 per TLS endpoint and one per sshd. What they will
   see: sshd logs the client version `SSH-2.0-ocp_pqc_measure`, and the
   routers see the server name `ocp-pqc-measure-no-route.<ingress domain>`,
   which must resolve from the machine running the audit.

## Run it

```sh
just audit-measure
```

Without `just`: `ansible-playbook audit.yml -e pqc_measure=true`.

The run log lists every target before it connects, then one line of results
per endpoint.

## Options

| Setting | Default | Effect |
|---|---|---|
| `pqc_measure` | `false` | Turn the measurement on |
| `pqc_measure_tls` | `true` | Measure TLS endpoints |
| `pqc_measure_ssh` | `true` | Measure sshd |
| `pqc_measure_timeout` | `5` | Seconds to wait for each connection and reply |
| `pqc_measure_pause` | `0.1` | Seconds between connections |
| `pqc_measure_addresses` | `{}` | Address per node name, when the audit machine reaches nodes on another address |

Example: `just audit-measure -e '{"pqc_measure_addresses": {"worker-0": "198.51.100.20"}}'`

## Read the results

- The report header shows when the measurement ran. "Measured endpoints"
  under the inventory lists what each endpoint accepted.
- Findings that used a measurement say so: `measured:` in Observed or in
  the evidence, or the note "Confirmed by handshake."
- `cbom.json` lists the measured groups per TLS version, so the framework
  profiles judge real groups instead of "needs evidence".

How a measurement changes a finding:

| Measured | Effect |
|---|---|
| An old TLS version accepted | FAIL, whatever the configuration says |
| ML-KEM hybrid group accepted, every older version refused | PASS. The note lists any classical groups also accepted |
| ML-KEM hybrid group accepted, an older version neither accepted nor refused | MANUAL. The note gives the probe's reason |
| Only pure ML-KEM accepted (no hybrid) | MANUAL: confirm your policy accepts pure ML-KEM |
| ML-KEM probes unclear | MANUAL. The note gives each probe's reason |
| No ML-KEM group accepted | FAIL |
| sshd offers an ML-KEM key exchange (`mlkem768x25519-sha256`) | PASS. The note lists classical key exchanges still offered |
| sshd offers only `sntrup761x25519` as post-quantum | FAIL: not a NIST-standardized algorithm |
| sshd offers no post-quantum key exchange | FAIL |
| Measurement failed (unreachable, no Ready node, no reply) | TLS: the configuration result stays (it is never a PASS for ML-KEM), the note says why. SSH: MANUAL |
| Pool with no machines | SSH: NOT_APPLICABLE |
| Endpoint not reachable from outside (pod network) | No change. Check it by hand: [VERIFY.md](VERIFY.md) |

A measurement never turns a FAIL or ERROR into a PASS, and a failed
measurement never leaves a PASS.

## Limits

- `openshift-apiserver` and `oauth-apiserver` run on the pod network and
  can't be reached from outside. Check them from a node:
  [VERIFY.md](VERIFY.md). Their ML-KEM findings stay MANUAL in the report.
- One node per pool is measured. Nodes in one pool share a configuration.
  A node with different settings would not be seen.
- TLS 1.2 groups on a server with an ECDSA certificate are only counted
  when accepted. A refusal may be about the certificate's curve, so it
  counts as unclear.
- "Chose X when offered every group" can follow the client's order. It is
  not proof of the server's own preference.
- Results describe that moment. Measure again after upgrades or changes.

## In Ansible Automation Platform

1. The execution environment must reach the ports above.
2. Add `pqc_measure: true` to the audit job template's extra variables, or
   make a second template for it.
