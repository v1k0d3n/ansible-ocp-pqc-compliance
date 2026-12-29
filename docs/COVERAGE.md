# What the audit checks

The audit covers the platform's own TLS endpoints, its CA certificates, its
nodes and a few cluster settings. It does not cover the whole cluster.

| Area | Checked | What is checked |
|---|---|---|
| Control plane TLS (API servers, OAuth, etcd, controller manager, scheduler) | Yes | TLS 1.3 only, cipher suites, ML-KEM key exchange |
| Ingress router TLS | Yes | Same, for every IngressController |
| Kubelet TLS | Yes | Same, for every MachineConfigPool |
| Platform CA certificates (7 bundles), proxy trusted CA, registry CAs | Yes | Signature algorithm (post-quantum or not), key strength, expiry |
| TLS profile settings | Yes | Profile set explicitly; all components follow it (where the Tech Preview gate is on) |
| FIPS mode | Yes | Same on every MachineConfigPool; enabled, when you require it |
| etcd encryption at rest | Yes | Enabled (aescbc, aesgcm or KMS) and finished on every API server |
| SSH user keys (MachineConfigs) | Yes | Key type and size; post-quantum or not. Comments are dropped |
| SSH key exchange and host keys | Measured only | Needs `just audit-measure`; MANUAL without it |
| Image signature trust roots | Yes | Key types in ClusterImagePolicy and ImagePolicy (post-quantum or not) |
| Pod network encryption (OVN IPsec) | Yes | Mode (Full, External, Disabled). The IKE key exchange is not readable: MANUAL when on |
| Node crypto policy (RHCOS) | Partly | Shown when a MachineConfig sets it |
| Serving (leaf) certificates | No | Not read. Operator-issued ones are signed by the CAs above; custom API or ingress certificates may not be |
| Other platform endpoints (operators, monitoring, registry, webhooks) | No | |
| Passthrough routes and your own workloads | No | |
| Service account token signing key | No | |
| etcd backups | No | |
| External services (identity providers, KMS, registries) | No | |
| Hosted control planes (HyperShift) | No | Not supported: the kubelet, FIPS and SSH checks report ERROR |

Anything the audit can't read or prove is reported as ERROR or MANUAL, never
as PASS.

## How ML-KEM is judged

ML-KEM exists only in TLS 1.3, so an endpoint that still accepts TLS 1.2 lets
any client connect without post-quantum protection.

Configuration alone never passes ML-KEM:

- TLS 1.2 or earlier allowed, or no ML-KEM group configured: FAIL.
- TLS 1.3 only: MANUAL. The note says when this project's own handshake
  test saw the component accept ML-KEM on the same release (so far 4.22
  and 5.0).
  That test is not evidence about your cluster.
- FIPS mode on or unknown: MANUAL, because FIPS mode can remove ML-KEM.

To get a PASS, measure: `just audit-measure` ([MEASURE.md](MEASURE.md)).
It passes an endpoint only when it accepts an ML-KEM hybrid group and
refuses every version below TLS 1.3.

A PASS means the endpoint accepts ML-KEM, not that every connection uses
it. A client that doesn't offer ML-KEM still connects with classical key
exchange.

OpenShift doesn't issue post-quantum certificates yet, so the certificate
signature finding stays open as a vendor dependency.

## Frameworks

Findings map to NIST SP 800-53, SP 800-52, SP 800-131A, NIST IR 8547,
FIPS 203/204/205, OMB M-26-15 and RFC 8996, and optionally CNSA 2.0. The
report shows the deadlines that apply to each open finding. Every check, with
its references: [CONTROLS.md](CONTROLS.md).

Dated framework profiles judge the CBOM separately and don't change the
findings: [PROFILES.md](PROFILES.md).
