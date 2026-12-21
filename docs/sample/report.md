# OpenShift post-quantum cryptography posture assessment

| | |
|---|---|
| Cluster version | 4.22.25 (channel stable-x) |
| Cluster ID | 00000000-0000-0000-0000-000000000000 |
| Platform / topology | None / HighlyAvailable |
| Evidence collected | 2026-12-21T00:00:00Z |
| Assessed by | test-user |
| Tool / catalog | ocp_pqc 0.1.0 / catalog 2026.12.1 |
| Frameworks | NIST SP 800-53 Rev. 5, NIST SP 800-52 Rev. 2, NIST SP 800-131A Rev. 2, NIST IR 8547, FIPS 203, FIPS 204, FIPS 205, OMB M-26-15, RFC 8996 |
| Run | sample |

This report presents evidence mapped to controls. It is not a compliance
determination: the assessor decides. Every check is read-only.

## Summary

| Status | Findings | Meaning |
|---|---:|---|
| FAIL | 26 | Evidence shows the control is not met |
| ERROR | 0 | Evidence could not be read; treated as not met |
| MANUAL | 0 | Configuration looks right but needs a measurement or human review |
| RISK_ACCEPTED | 1 | Not met; covered by an approved, unexpired risk acceptance |
| PASS | 21 | Evidence shows the control is met |
| NOT_APPLICABLE | 4 | Does not apply to this cluster or selected frameworks |

Open findings by severity: critical **1**, high **21**, medium **2**, low **2**.

| Control | Title | Severity | Status | Open findings |
|---|---|---|---|---:|
| PQC-CFG-01 | Cluster TLS profile is set explicitly | low | **OPEN** | 1 |
| PQC-CFG-02 | All components adhere to the cluster TLS profile | medium | **NOT_APPLICABLE** | 0 |
| PQC-DAR-01 | etcd data is encrypted at rest | medium | **RISK_ACCEPTED** | 0 |
| PQC-FIPS-01 | FIPS mode is enabled consistently | high | **NOT_APPLICABLE** | 0 |
| PQC-KEX-01 | ML-KEM hybrid key exchange is in effect | high | **OPEN** | 10 |
| PQC-KEX-02 | ML-KEM-1024 key establishment (CNSA 2.0) | high | **NOT_APPLICABLE** | 0 |
| PQC-PKI-01 | Certificates use post-quantum signatures | medium | **OPEN** | 2 |
| PQC-PKI-02 | Certificates meet classical minimum strength | high | **SATISFIED** | 0 |
| PQC-PKI-03 | No expired certificates in trust bundles | low | **OPEN** | 1 |
| PQC-TLS-01 | Control plane accepts TLS 1.3 only | high | **OPEN** | 7 |
| PQC-TLS-02 | Ingress (router) accepts TLS 1.3 only | high | **OPEN** | 1 |
| PQC-TLS-03 | Kubelet accepts TLS 1.3 only | high | **OPEN** | 2 |
| PQC-TLS-04 | TLS 1.2 minimum (no TLS 1.0 or 1.1) | critical | **OPEN** | 1 |
| PQC-TLS-05 | No weak TLS 1.2 cipher suites | high | **OPEN** | 1 |

## Deadlines that apply to open controls

| Date | Source | Requirement | Controls |
|---|---|---|---|
| 2030-01-02 | OMB M-26-15 / EO 14306 | U.S. federal systems: support TLS 1.3 | PQC-KEX-01, PQC-TLS-01, PQC-TLS-02, PQC-TLS-03 |
| 2030-12-31 | EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15 | U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems | PQC-KEX-01, PQC-TLS-01, PQC-TLS-02, PQC-TLS-03 |
| 2031-12-31 | EO 14412 Sec. 4(b)(iii), implemented by OMB M-26-15 | U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC digital signatures; not national security systems | PQC-PKI-01 |
| 2035-12-31 | NIST IR 8547 | Quantum-vulnerable key establishment disallowed under NIST standards after 2035 | PQC-KEX-01, PQC-TLS-01, PQC-TLS-02, PQC-TLS-03 |
| 2035-12-31 | NIST IR 8547 | RSA, ECDSA and EdDSA signatures disallowed under NIST standards after 2035 | PQC-PKI-01 |

## Findings that need action

### PQC-TLS-04: TLS 1.2 minimum (no TLS 1.0 or 1.1)

Severity **critical** · Category Data in transit

- **What is checked:** Every TLS surface assessed above has a minimum of TLS 1.2 or later. This is the classical baseline, not a post-quantum requirement: a surface that still accepts TLS 1.2 passes here but is not PQC-ready. PQC needs TLS 1.3 only (PQC-TLS-01 to 03) with ML-KEM key exchange (PQC-KEX-01).
- **Why it matters:** TLS 1.0 and 1.1 are deprecated (RFC 8996). Under NIST SP 800-52 Rev. 2 (Section 3.1), government-only servers shall not use TLS 1.0 and should not use TLS 1.1; other servers are generally discouraged from both. TLS 1.2 may be disabled on servers that support TLS 1.3, so a TLS 1.3-only surface meets this control. The Old profile enables TLS 1.0 and 1.1 (on the Ingress Controller, TLS 1.1: the operator converts 1.0 to 1.1).
- **Impact while open:** Exposes connections to known protocol attacks (BEAST on TLS 1.0, weak MD5/SHA-1 handshake constructions) and fails common audit baselines outright.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| ingress/default | **FAIL** | TLS 1.1 | TLS 1.2 or later | IngressController status.tlsProfile | Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| etcd | **PASS** | TLS 1.2 | TLS 1.2 or later | operator observedConfig | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| kube-apiserver | **PASS** | TLS 1.2 | TLS 1.2 or later | operator observedConfig | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| kube-controller-manager | **PASS** | TLS 1.2 | TLS 1.2 or later | operator observedConfig | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| kube-scheduler | **PASS** | TLS 1.2 | TLS 1.2 or later | operator observedConfig | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| kubelet/master | **PASS** | TLS 1.2 | TLS 1.2 or later | rendered MachineConfig rendered-master-1 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| kubelet/worker | **PASS** | TLS 1.2 | TLS 1.2 or later | rendered MachineConfig rendered-worker-1 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| oauth-apiserver | **PASS** | TLS 1.2 | TLS 1.2 or later | operator observedConfig | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| oauth-server | **PASS** | TLS 1.2 | TLS 1.2 or later | operator observedConfig | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| openshift-apiserver | **PASS** | TLS 1.2 | TLS 1.2 or later | operator observedConfig | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |

**Known weaknesses**

- **Deprecated TLS 1.0 / 1.1**: TLS 1.0 and 1.1 depend on MD5 and SHA-1 in the handshake and lack modern AEAD cipher suites. Deprecated by RFC 8996. NIST SP 800-52 Rev. 2: TLS 1.0 not allowed and TLS 1.1 discouraged for government-only servers; both generally discouraged for public-facing ones.

**How to fix:** Replace the Old (or a Custom TLS 1.0/1.1) profile. Intermediate meets this baseline; PQC needs Modern (TLS 1.3 only), which also meets it.
Implementation: ocp-pqc-upgrades Steps 1-4.

```sh
oc get apiserver cluster -o jsonpath='{.spec.tlsSecurityProfile}'
```

- **Disruption:** Same as the matching TLS 1.3 control for the surface.
- **Rollback:** Same as the matching TLS 1.3 control for the surface.
- **References:** NIST SP 800-52 Rev. 2 Section 3.1 (TLS 1.0 not allowed and TLS 1.1 discouraged for government-only servers); RFC 8996 RFC 8996 (Deprecating TLS 1.0 and TLS 1.1); NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 CM-6 (Configuration settings)

### PQC-KEX-01: ML-KEM hybrid key exchange is in effect

Severity **high** · Category Post-quantum key establishment

- **What is checked:** Per surface: TLS 1.3 is the minimum, the configured TLS groups (OpenShift 5.x) include an ML-KEM hybrid group, and this OpenShift release is known to offer X25519MLKEM768. Releases not yet verified by handshake are reported MANUAL, not PASS. So is every surface when FIPS mode is on or cannot be read: in FIPS mode the ML-KEM hybrids may not be offered at all (see PQC-FIPS-01). The result comes from configuration, not from connecting, and it describes what each endpoint accepts. A client that does not offer ML-KEM still gets classical key exchange: Red Hat states that kube-apiserver's connections to etcd use classical key exchange.
- **Why it matters:** ML-KEM (FIPS 203) hybrid key exchange protects session keys against future quantum attack while keeping classical X25519 security. It only protects connections that negotiate it.
- **Impact while open:** Sessions that use classical key exchange only are exposed to harvest-now-decrypt-later collection for as long as the recorded data stays sensitive.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| etcd | **FAIL** | TLS 1.2 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | operator observedConfig | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |
| ingress/default | **FAIL** | TLS 1.1 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | IngressController status.tlsProfile | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |
| kube-apiserver | **FAIL** | TLS 1.2 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | operator observedConfig | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |
| kube-controller-manager | **FAIL** | TLS 1.2 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | operator observedConfig | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |
| kube-scheduler | **FAIL** | TLS 1.2 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | operator observedConfig | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |
| kubelet/master | **FAIL** | TLS 1.2 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | rendered MachineConfig rendered-master-1 | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |
| kubelet/worker | **FAIL** | TLS 1.2 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | rendered MachineConfig rendered-worker-1 | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |
| oauth-apiserver | **FAIL** | TLS 1.2 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | operator observedConfig | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |
| oauth-server | **FAIL** | TLS 1.2 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | operator observedConfig | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |
| openshift-apiserver | **FAIL** | TLS 1.2 allowed (classical key exchange only) | TLS 1.3 only, ML-KEM hybrid group | operator observedConfig | TLS 1.2 has no ML-KEM key exchange; any client that negotiates it uses classical key exchange |

**Known weaknesses**

- **Harvest now, decrypt later**: An adversary records encrypted traffic today and decrypts it once a cryptanalytically relevant quantum computer can break the classical key exchange (ECDHE, finite-field DH, RSA). Exposure lasts as long as the recorded data stays sensitive.

**How to fix:** Enforce TLS 1.3 on the surface (PQC-TLS-01 to 03). On OpenShift 5.x the named profiles include X25519MLKEM768 by default; a Custom groups list (TLSGroupPreferences feature gate, Tech Preview) must keep an ML-KEM group.
Implementation: ocp-pqc-upgrades Steps 1-4.

```sh
openssl s_client -connect <host>:<port> -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep 'Negotiated TLS1.3 group'
```

- **Disruption:** Same as the matching TLS 1.3 control for the surface.
- **Rollback:** Same as the matching TLS 1.3 control for the surface.
- **References:** FIPS 203 FIPS 203 (Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)); NIST IR 8547 Sections 3.2.1 and 4.1.2 (Hybrid key establishment; quantum-vulnerable schemes disallowed after 2035); OMB M-26-15 OMB M-26-15 (High value assets and high-impact systems: PQC key establishment by December 31, 2030); NIST SP 800-53 Rev. 5 SC-12 (Cryptographic key establishment and management); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection)
- **Deadlines:** 2030-01-02: U.S. federal systems: support TLS 1.3 (OMB M-26-15 / EO 14306); 2030-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems (EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15); 2035-12-31: Quantum-vulnerable key establishment disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-TLS-01: Control plane accepts TLS 1.3 only

Severity **high** · Category Data in transit

- **What is checked:** The minimum TLS version each control-plane component actually serves: kube-apiserver, openshift-apiserver, oauth-server, oauth-apiserver, etcd, kube-controller-manager and kube-scheduler. Evidence is the configuration each component's operator has rendered (spec.observedConfig), not the requested profile.
- **Why it matters:** ML-KEM hybrid key exchange exists only in TLS 1.3. A component that still accepts TLS 1.2 lets any client negotiate classical key exchange (ECDHE, or RSA under Old or Custom profiles), which a cryptographically relevant quantum computer can break.
- **Impact while open:** Traffic to the control plane (API calls, credentials, secrets returned by the API, etcd replication) negotiated over TLS 1.2 can be recorded today and decrypted later ("harvest now, decrypt later").

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| etcd | **FAIL** | TLS 1.2 | TLS 1.3 | operator observedConfig | accepts TLS 1.2 connections |
| kube-apiserver | **FAIL** | TLS 1.2 | TLS 1.3 | operator observedConfig | accepts TLS 1.2 connections |
| kube-controller-manager | **FAIL** | TLS 1.2 | TLS 1.3 | operator observedConfig | accepts TLS 1.2 connections |
| kube-scheduler | **FAIL** | TLS 1.2 | TLS 1.3 | operator observedConfig | accepts TLS 1.2 connections |
| oauth-apiserver | **FAIL** | TLS 1.2 | TLS 1.3 | operator observedConfig | accepts TLS 1.2 connections |
| oauth-server | **FAIL** | TLS 1.2 | TLS 1.3 | operator observedConfig | accepts TLS 1.2 connections |
| openshift-apiserver | **FAIL** | TLS 1.2 | TLS 1.3 | operator observedConfig | accepts TLS 1.2 connections |

**Known weaknesses**

- **Harvest now, decrypt later**: An adversary records encrypted traffic today and decrypts it once a cryptanalytically relevant quantum computer can break the classical key exchange (ECDHE, finite-field DH, RSA). Exposure lasts as long as the recorded data stays sensitive.

**How to fix:** Set the cluster APIServer TLS profile to Modern (TLS 1.3 minimum).
Implementation: ocp-pqc-upgrades Step 4.

```sh
oc get apiserver cluster -o yaml > apiserver-before.yaml
oc patch apiserver cluster --type=merge -p '{"spec":{"tlsSecurityProfile":{"type":"Modern","modern":{}}}}'
```

- **Disruption:** Every control-plane component rolls out (minutes of API unavailability on single-node clusters). Kubelet and crio-metrics-proxy TLS settings follow the APIServer profile unless a KubeletConfig sets one, so every pool's rendered configuration changes and its nodes are drained and rebooted (observed on 4.22; the same templates exist in 5.0). Clients, load balancer health checks and integrations that only speak TLS 1.2 to the API stop working. Take an etcd backup first.
- **Rollback:** Restore the previous profile from apiserver-before.yaml (or set spec.tlsSecurityProfile back). Rollback causes the same rollout and reboots. If the API is unreachable, follow docs/BREAK-GLASS.md.
- **References:** NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection); NIST SP 800-53 Rev. 5 CM-6 (Configuration settings); NIST SP 800-52 Rev. 2 Section 3.1 (TLS 1.3 support required since January 1, 2024; TLS 1.2 may be disabled where not needed for interoperability (NIST does not require TLS 1.3 only)); NIST IR 8547 Section 4.1.2, Table 4 (Quantum-vulnerable key establishment deprecated after 2030, disallowed after 2035); OMB M-26-15 OMB M-26-15 (Federal systems must support TLS 1.3 by January 2, 2030)
- **Deadlines:** 2030-01-02: U.S. federal systems: support TLS 1.3 (OMB M-26-15 / EO 14306); 2030-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems (EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15); 2035-12-31: Quantum-vulnerable key establishment disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-TLS-02: Ingress (router) accepts TLS 1.3 only

Severity **high** · Category Data in transit

- **What is checked:** The minimum TLS version each IngressController serves, from the effective profile the ingress operator publishes in status.tlsProfile.
- **Why it matters:** The router terminates TLS for edge and re-encrypt routes, including the web console. Accepting TLS 1.2 allows classical-only key exchange. (The OAuth login route is passthrough: its TLS ends at oauth-server, covered by PQC-TLS-01.)
- **Impact while open:** Application and console traffic through the router negotiated over TLS 1.2 is exposed to harvest-now-decrypt-later collection.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| ingress/default | **FAIL** | TLS 1.1 | TLS 1.3 | IngressController status.tlsProfile | accepts TLS 1.1 connections |

**Known weaknesses**

- **Harvest now, decrypt later**: An adversary records encrypted traffic today and decrypts it once a cryptanalytically relevant quantum computer can break the classical key exchange (ECDHE, finite-field DH, RSA). Exposure lasts as long as the recorded data stays sensitive.
- **Deprecated TLS 1.0 / 1.1**: TLS 1.0 and 1.1 depend on MD5 and SHA-1 in the handshake and lack modern AEAD cipher suites. Deprecated by RFC 8996. NIST SP 800-52 Rev. 2: TLS 1.0 not allowed and TLS 1.1 discouraged for government-only servers; both generally discouraged for public-facing ones.

**How to fix:** Set the IngressController TLS profile to Modern.
Implementation: ocp-pqc-upgrades Step 1.

```sh
oc get ingresscontroller <name> -n openshift-ingress-operator -o yaml > ingress-before.yaml
oc patch ingresscontroller <name> -n openshift-ingress-operator --type=merge -p '{"spec":{"tlsSecurityProfile":{"type":"Modern","modern":{}}}}'
```

- **Disruption:** Router pods are replaced in a rolling update (one at a time with the default two replicas). Clients that cannot speak TLS 1.3 (old browsers, old Java or embedded clients) can no longer connect to routes. Passthrough routes are not affected: their TLS ends in the pod.
- **Rollback:** Restore the previous spec.tlsSecurityProfile from ingress-before.yaml.
- **References:** NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection); NIST SP 800-52 Rev. 2 Section 3.1 (TLS 1.3 support required since January 1, 2024; TLS 1.2 may be disabled where not needed for interoperability (NIST does not require TLS 1.3 only)); NIST IR 8547 Section 4.1.2, Table 4 (Quantum-vulnerable key establishment deprecated after 2030, disallowed after 2035); OMB M-26-15 OMB M-26-15 (Federal systems must support TLS 1.3 by January 2, 2030)
- **Deadlines:** 2030-01-02: U.S. federal systems: support TLS 1.3 (OMB M-26-15 / EO 14306); 2030-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems (EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15); 2035-12-31: Quantum-vulnerable key establishment disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-TLS-03: Kubelet accepts TLS 1.3 only

Severity **high** · Category Data in transit

- **What is checked:** tlsMinVersion in /etc/kubernetes/kubelet.conf of the rendered MachineConfig each pool is running.
- **Why it matters:** The kubelet API (port 10250) serves logs, exec and port-forward sessions and metrics. Accepting TLS 1.2 allows classical-only key exchange.
- **Impact while open:** Exec sessions, logs and metrics between the control plane and nodes negotiated over TLS 1.2 are exposed to harvest-now-decrypt-later collection.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| kubelet/master | **FAIL** | TLS 1.2 | TLS 1.3 | rendered MachineConfig rendered-master-1 | accepts TLS 1.2 connections |
| kubelet/worker | **FAIL** | TLS 1.2 | TLS 1.3 | rendered MachineConfig rendered-worker-1 | accepts TLS 1.2 connections |

**Known weaknesses**

- **Harvest now, decrypt later**: An adversary records encrypted traffic today and decrypts it once a cryptanalytically relevant quantum computer can break the classical key exchange (ECDHE, finite-field DH, RSA). Exposure lasts as long as the recorded data stays sensitive.

**How to fix:** Create a KubeletConfig with the Modern profile for each pool (or patch the existing KubeletConfig that already selects the pool).
Implementation: ocp-pqc-upgrades Steps 2 (workers) and 3 (control plane).

```sh
oc label mcp <pool> pools.operator.machineconfiguration.openshift.io/<pool>=   # custom pools only, if missing
oc apply -f kubeletconfig-<pool>.yaml   # spec.tlsSecurityProfile: {type: Modern, modern: {}}
```

- **Disruption:** The Machine Config Operator drains and reboots every node in the pool, one at a time (maxUnavailable). PodDisruptionBudgets that allow zero disruptions stall the drain.
- **Rollback:** Delete the KubeletConfig you created, or restore the patched one. This causes the same rolling reboot.
- **References:** NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection); NIST SP 800-52 Rev. 2 Section 3.1 (TLS 1.3 support required since January 1, 2024; TLS 1.2 may be disabled where not needed for interoperability (NIST does not require TLS 1.3 only)); NIST IR 8547 Section 4.1.2, Table 4 (Quantum-vulnerable key establishment deprecated after 2030, disallowed after 2035); OMB M-26-15 OMB M-26-15 (Federal systems must support TLS 1.3 by January 2, 2030)
- **Deadlines:** 2030-01-02: U.S. federal systems: support TLS 1.3 (OMB M-26-15 / EO 14306); 2030-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems (EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15); 2035-12-31: Quantum-vulnerable key establishment disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-TLS-05: No weak TLS 1.2 cipher suites

Severity **high** · Category Data in transit

- **What is checked:** The cipher suites each surface accepts. A suite is flagged if it uses 3DES, static RSA key exchange, CBC mode or HMAC-SHA1. Surfaces with a TLS 1.3 minimum pass: TLS 1.2 suites cannot be negotiated there.
- **Why it matters:** The flags are not all NIST prohibitions. 3DES suites are not allowed by NIST SP 800-52 Rev. 2 (Section 3.3.1.1), and SP 800-131A Rev. 2 disallows 3DES encryption and PKCS#1 v1.5 RSA key transport after 2023 (Tables 1 and 5). SP 800-52 Rev. 2 still permits CBC and HMAC-SHA1 suites but prefers AEAD (GCM or CCM) suites with ephemeral key exchange; they are flagged because OpenShift's Intermediate and Modern profiles exclude them and CBC mode has a long record of padding-oracle attacks. The Old profile includes all four kinds.
- **Impact while open:** Known attacks apply (see the vulnerability notes on each finding). Static RSA key exchange has no forward secrecy: one stolen server key decrypts all recorded sessions.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| ingress/default | **FAIL** | 2 weak suite(s) | AEAD suites with forward secrecy | IngressController status.tlsProfile |  |
| etcd | **PASS** | 9 suites, none weak | AEAD suites with forward secrecy | operator observedConfig |  |
| kube-apiserver | **PASS** | 9 suites, none weak | AEAD suites with forward secrecy | operator observedConfig |  |
| kube-controller-manager | **PASS** | 9 suites, none weak | AEAD suites with forward secrecy | operator observedConfig |  |
| kube-scheduler | **PASS** | 9 suites, none weak | AEAD suites with forward secrecy | operator observedConfig |  |
| kubelet/master | **PASS** | 9 suites, none weak | AEAD suites with forward secrecy | rendered MachineConfig rendered-master-1 |  |
| kubelet/worker | **PASS** | 9 suites, none weak | AEAD suites with forward secrecy | rendered MachineConfig rendered-worker-1 |  |
| oauth-apiserver | **PASS** | 9 suites, none weak | AEAD suites with forward secrecy | operator observedConfig |  |
| oauth-server | **PASS** | 9 suites, none weak | AEAD suites with forward secrecy | operator observedConfig |  |
| openshift-apiserver | **PASS** | 9 suites, none weak | AEAD suites with forward secrecy | operator observedConfig |  |

**Known weaknesses**

- **CBC padding oracle (Lucky Thirteen family)** (CVE-2013-0169): Timing side channels in TLS CBC mode (MAC-then-encrypt) that allow plaintext recovery; repeatedly re-found in implementations. CBC suites are still permitted by NIST SP 800-52 Rev. 2, which prefers GCM or CCM.
- **HMAC-SHA1 cipher suites**: Legacy suites that authenticate records with HMAC-SHA1. Not directly exploitable today, and still permitted by NIST SP 800-52 Rev. 2, which prefers AEAD suites. OpenShift's Intermediate and Modern profiles exclude them.
- **Static RSA key exchange (no forward secrecy)**: The session key is encrypted to the server's long-term RSA key. Anyone who later obtains that key decrypts every recorded session. Implementations have repeatedly been exposed to Bleichenbacher-style oracles (ROBOT, 2017). NIST SP 800-52 Rev. 2 deprecates RSA key transport in TLS; SP 800-131A Rev. 2 disallows PKCS#1 v1.5 key transport after 2023.
- **SWEET32** (CVE-2016-2183): Birthday attack on 64-bit block ciphers (3DES) that recovers plaintext from long-lived connections. NIST SP 800-52 Rev. 2 does not allow 3DES suites; SP 800-131A Rev. 2 disallows 3DES encryption after 2023.

**Weak suites accepted**

- `DES-CBC3-SHA`: SWEET32, CBC_PADDING_ORACLE, SHA1_MAC, STATIC_RSA_KEX
- `AES128-SHA`: CBC_PADDING_ORACLE, SHA1_MAC, STATIC_RSA_KEX

**How to fix:** Move the surface to Intermediate (AEAD, ECDHE only) or Modern.
Implementation: ocp-pqc-upgrades Steps 1-4.

- **Disruption:** Same as the matching TLS 1.3 control for the surface.
- **Rollback:** Same as the matching TLS 1.3 control for the surface.
- **References:** NIST SP 800-52 Rev. 2 Section 3.3.1 (Cipher suite selection); NIST SP 800-131A Rev. 2 Tables 1 and 5 (3DES encryption and PKCS#1 v1.5 key transport disallowed after 2023); NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection)

### PQC-PKI-01: Certificates use post-quantum signatures

Severity **medium** · Category Public key infrastructure

- **What is checked:** The signature algorithm of every certificate in the platform CA bundles (configured in pqc_certificate_bundles). ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) count as post-quantum.
- **Why it matters:** RSA and ECDSA signatures can be forged with a cryptographically relevant quantum computer. NIST IR 8547 (final, October 2026) deprecates RSA, ECDSA and EdDSA after 2030 and disallows them after 2035.
- **Impact while open:** Until replaced, an adversary with such a computer could impersonate the API server, the router or a node. Unlike key exchange, this is not a risk for recorded traffic; it is a deadline for replacement.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| openshift-config-managed/kube-apiserver-server-ca | **FAIL** | 2 classical signature(s): ecdsa-with-SHA256, sha256WithRSAEncryption | ML-DSA or SLH-DSA signatures |  |  |
| openshift-config/etcd-ca-bundle | **FAIL** | 1 classical signature(s): sha256WithRSAEncryption | ML-DSA or SLH-DSA signatures |  |  |

**Known weaknesses**

- **Quantum-vulnerable signatures**: Shor's algorithm breaks RSA, ECDSA and EdDSA. With a cryptanalytically relevant quantum computer an adversary could forge certificates and impersonate services. NIST IR 8547 deprecates these signatures after 2030 and disallows them after 2035.

**How to fix:** No in-product remediation exists yet: OpenShift issues RSA and ECDSA certificates. Track as a plan of action and milestone (POA&M) item that depends on the vendor, and record the target date from your migration plan.
Implementation: Not available (vendor dependency).

- **Disruption:** Not applicable.
- **Rollback:** Not applicable.
- **Vendor dependency:** no fix is available in this OpenShift release. Track it as a POA&M item.
- **References:** FIPS 204 FIPS 204 (Module-Lattice-Based Digital Signature Standard (ML-DSA)); FIPS 205 FIPS 205 (Stateless Hash-Based Digital Signature Standard (SLH-DSA)); NIST IR 8547 Section 4.1.1, Table 2 (RSA, ECDSA, EdDSA deprecated after 2030, disallowed after 2035); OMB M-26-15 OMB M-26-15 (High value assets and high-impact systems: PQC signatures by December 31, 2031); NIST SP 800-53 Rev. 5 SC-17 (Public key infrastructure certificates); NIST SP 800-53 Rev. 5 CA-5 (Plan of action and milestones)
- **Deadlines:** 2031-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC digital signatures; not national security systems (EO 14412 Sec. 4(b)(iii), implemented by OMB M-26-15); 2035-12-31: RSA, ECDSA and EdDSA signatures disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-CFG-01: Cluster TLS profile is set explicitly

Severity **low** · Category Configuration management

- **What is checked:** The APIServer spec.tlsSecurityProfile is set rather than left to the platform default.
- **Why it matters:** An unset profile follows the platform default (Intermediate on both 4.x and 5.x today, so TLS 1.2 stays enabled). Setting a profile explicitly records intent and keeps the platform default from deciding it. Red Hat notes that a named profile's effective settings can still change between releases; only a Custom profile pins exact settings.
- **Impact while open:** The documented baseline and the running configuration can drift apart silently.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| apiserver/cluster | **FAIL** | unset (platform default Intermediate) | explicit profile |  | The effective profile changes when the platform default changes on upgrade |

**How to fix:** Set the profile you intend explicitly (Modern for PQC).
Implementation: ocp-pqc-upgrades Step 4.

```sh
oc get apiserver cluster -o jsonpath='{.spec.tlsSecurityProfile}{"\n"}'
```

- **Disruption:** See PQC-TLS-01.
- **Rollback:** See PQC-TLS-01.
- **References:** NIST SP 800-53 Rev. 5 CM-2 (Baseline configuration); NIST SP 800-53 Rev. 5 CM-6 (Configuration settings)

### PQC-PKI-03: No expired certificates in trust bundles

Severity **low** · Category Public key infrastructure

- **What is checked:** Certificates in the platform CA bundles whose notAfter date has passed.
- **Why it matters:** Expired CA certificates should be removed so the trust bundle states only what is trusted. Operator-managed bundles prune them on rotation.
- **Impact while open:** An inaccurate cryptographic inventory, and noise that hides real changes.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| openshift-config/etcd-ca-bundle | **FAIL** | 1 expired | no expired certificates |  |  |
| openshift-config-managed/kube-apiserver-server-ca | **PASS** | none expired | no expired certificates |  |  |

**How to fix:** Remove expired certificates from user-provided bundles; for operator-managed bundles, confirm the operator is healthy.
Implementation: Not automated.

- **Disruption:** None.
- **Rollback:** Not applicable.
- **References:** NIST SP 800-53 Rev. 5 SC-17 (Public key infrastructure certificates)

## Risk accepted

| Finding | Reason | Approved by | Ticket | Expires |
|---|---|---|---|---|
| PQC-DAR-01:apiserver/cluster | Encryption at rest is scheduled for the next change window. | Test approver | TEST-1 | 2099-12-31 |

## Checks passed

| Control | Subject | Observed | Note |
|---|---|---|---|
| PQC-TLS-04 TLS 1.2 minimum (no TLS 1.0 or 1.1) | etcd | TLS 1.2 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| PQC-TLS-04 TLS 1.2 minimum (no TLS 1.0 or 1.1) | kube-apiserver | TLS 1.2 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| PQC-TLS-04 TLS 1.2 minimum (no TLS 1.0 or 1.1) | kube-controller-manager | TLS 1.2 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| PQC-TLS-04 TLS 1.2 minimum (no TLS 1.0 or 1.1) | kube-scheduler | TLS 1.2 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| PQC-TLS-04 TLS 1.2 minimum (no TLS 1.0 or 1.1) | kubelet/master | TLS 1.2 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| PQC-TLS-04 TLS 1.2 minimum (no TLS 1.0 or 1.1) | kubelet/worker | TLS 1.2 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| PQC-TLS-04 TLS 1.2 minimum (no TLS 1.0 or 1.1) | oauth-apiserver | TLS 1.2 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| PQC-TLS-04 TLS 1.2 minimum (no TLS 1.0 or 1.1) | oauth-server | TLS 1.2 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| PQC-TLS-04 TLS 1.2 minimum (no TLS 1.0 or 1.1) | openshift-apiserver | TLS 1.2 | Classical baseline met. Not PQC-ready: PQC needs TLS 1.3 only (PQC-TLS-01 to 03). |
| PQC-PKI-02 Certificates meet classical minimum strength | openshift-config-managed/kube-apiserver-server-ca | 2 certificate(s), none weak |  |
| PQC-PKI-02 Certificates meet classical minimum strength | openshift-config/etcd-ca-bundle | 1 certificate(s), none weak |  |
| PQC-TLS-05 No weak TLS 1.2 cipher suites | etcd | 9 suites, none weak |  |
| PQC-TLS-05 No weak TLS 1.2 cipher suites | kube-apiserver | 9 suites, none weak |  |
| PQC-TLS-05 No weak TLS 1.2 cipher suites | kube-controller-manager | 9 suites, none weak |  |
| PQC-TLS-05 No weak TLS 1.2 cipher suites | kube-scheduler | 9 suites, none weak |  |
| PQC-TLS-05 No weak TLS 1.2 cipher suites | kubelet/master | 9 suites, none weak |  |
| PQC-TLS-05 No weak TLS 1.2 cipher suites | kubelet/worker | 9 suites, none weak |  |
| PQC-TLS-05 No weak TLS 1.2 cipher suites | oauth-apiserver | 9 suites, none weak |  |
| PQC-TLS-05 No weak TLS 1.2 cipher suites | oauth-server | 9 suites, none weak |  |
| PQC-TLS-05 No weak TLS 1.2 cipher suites | openshift-apiserver | 9 suites, none weak |  |
| PQC-PKI-03 No expired certificates in trust bundles | openshift-config-managed/kube-apiserver-server-ca | none expired |  |
| PQC-OPS-01 Cluster operators are settled | clusteroperators | 2 settled |  |
| PQC-OPS-02 Custom MachineConfigPools carry their selector label | pool/master | label present |  |
| PQC-OPS-02 Custom MachineConfigPools carry their selector label | pool/worker | label present |  |

## Not applicable

| Control | Reason |
|---|---|
| PQC-FIPS-01 pool/master | not required (require_fips: false) |
| PQC-FIPS-01 pool/worker | not required (require_fips: false) |
| PQC-KEX-02 cluster | only assessed when framework cnsa_2_0 is selected |
| PQC-CFG-02 apiserver/cluster | StrictAllComponents |

## Readiness (not scored)

| Check | Subject | Status | Observed | Note |
|---|---|---|---|---|
| PQC-OPS-01 Cluster operators are settled | clusteroperators | PASS | 2 settled |  |
| PQC-OPS-02 Custom MachineConfigPools carry their selector label | pool/master | PASS | label present |  |
| PQC-OPS-02 Custom MachineConfigPools carry their selector label | pool/worker | PASS | label present |  |

## Cryptographic inventory

### TLS surfaces

| Surface | Minimum TLS | Suites | TLS groups | Evidence | Inheritance |
|---|---|---:|---|---|---|
| etcd | VersionTLS12 | 9 | component default | operator observedConfig | APIServer profile unset; platform default for OpenShift 4 is Intermediate |
| kube-apiserver | VersionTLS12 | 9 | component default | operator observedConfig | APIServer profile unset; platform default for OpenShift 4 is Intermediate |
| kube-controller-manager | VersionTLS12 | 9 | component default | operator observedConfig | APIServer profile unset; platform default for OpenShift 4 is Intermediate |
| kube-scheduler | VersionTLS12 | 9 | component default | operator observedConfig | APIServer profile unset; platform default for OpenShift 4 is Intermediate |
| oauth-apiserver | VersionTLS12 | 9 | component default | operator observedConfig | APIServer profile unset; platform default for OpenShift 4 is Intermediate |
| oauth-server | VersionTLS12 | 9 | component default | operator observedConfig | APIServer profile unset; platform default for OpenShift 4 is Intermediate |
| openshift-apiserver | VersionTLS12 | 9 | component default | operator observedConfig | APIServer profile unset; platform default for OpenShift 4 is Intermediate |
| ingress/default | VersionTLS11 | 3 | component default | IngressController status.tlsProfile | APIServer profile unset; platform default for OpenShift 4 is Intermediate |
| kubelet/master | VersionTLS12 | 9 | component default | rendered MachineConfig rendered-master-1 | APIServer profile unset; platform default for OpenShift 4 is Intermediate |
| kubelet/worker | VersionTLS12 | 9 | component default | rendered MachineConfig rendered-worker-1 | APIServer profile unset; platform default for OpenShift 4 is Intermediate |

### Certificates in platform CA bundles

| Bundle | Purpose | Subject | Signature | Key | Expires | Post-quantum |
|---|---|---|---|---|---|---|
| openshift-config-managed/kube-apiserver-server-ca | test bundle | CN=test-rsa-ca | sha256WithRSAEncryption | RSA-2048 | 2035-12-30 | no |
| openshift-config-managed/kube-apiserver-server-ca | test bundle | CN=test-ec-ca | ecdsa-with-SHA256 | EC-secp256r1 | 2035-12-30 | no |
| openshift-config/etcd-ca-bundle | test bundle | CN=test-expired-ca | sha256WithRSAEncryption | RSA-2048 | 2020-01-31 | no |

## Evidence sources

| Source | Read | Detail |
|---|---|---|
| clusterversion | yes |  |
| infrastructure | yes |  |
| apiserver | yes |  |
| featuregate | yes |  |
| ingresscontrollers | yes |  |
| kubeletconfigs | yes |  |
| machineconfigpools | yes |  |
| rendered_mc:rendered-master-1 | yes |  |
| rendered_mc:rendered-worker-1 | yes |  |
| nodes | yes |  |
| clusteroperators | yes |  |
| op_kubeapiserver | yes |  |
| op_openshiftapiserver | yes |  |
| op_etcd | yes |  |
| op_kubecontrollermanager | yes |  |
| op_kubescheduler | yes |  |
| op_authentication | yes |  |
| cm:openshift-config-managed/kube-apiserver-server-ca | yes |  |
| cm:openshift-config/etcd-ca-bundle | yes |  |

## Frameworks referenced

| Framework | Title | Status | Source |
|---|---|---|---|
| NIST SP 800-53 Rev. 5 | Security and Privacy Controls for Information Systems and Organizations | final | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final |
| NIST SP 800-52 Rev. 2 | Guidelines for the Selection, Configuration, and Use of TLS Implementations | final (2019); NIST IR 8547 states the next revision will add hybrid ML-KEM guidance | https://csrc.nist.gov/pubs/sp/800/52/r2/final |
| NIST SP 800-131A Rev. 2 | Transitioning the Use of Cryptographic Algorithms and Key Lengths | final | https://csrc.nist.gov/pubs/sp/800/131/a/r2/final |
| NIST IR 8547 | Transition to Post-Quantum Cryptography Standards | final (October 2026) | https://csrc.nist.gov/pubs/ir/8547/final |
| FIPS 203 | Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM) | final (August 2024) | https://csrc.nist.gov/pubs/fips/203/final |
| FIPS 204 | Module-Lattice-Based Digital Signature Standard (ML-DSA) | final (August 2024) | https://csrc.nist.gov/pubs/fips/204/final |
| FIPS 205 | Stateless Hash-Based Digital Signature Standard (SLH-DSA) | final (August 2024) | https://csrc.nist.gov/pubs/fips/205/final |
| OMB M-26-15 | Execution of the Migration to Post-Quantum Cryptography (implements EO 14412) | in effect (June 2026); applies to U.S. federal agencies | https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf |
| RFC 8996 | Deprecating TLS 1.0 and TLS 1.1 | Best Current Practice (March 2021) | https://www.rfc-editor.org/rfc/rfc8996 |
