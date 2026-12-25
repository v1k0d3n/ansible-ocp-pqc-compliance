# OpenShift post-quantum cryptography posture assessment

| | |
|---|---|
| Cluster version | 4.22.25 (channel stable-x) |
| Cluster ID | 00000000-0000-0000-0000-000000000000 |
| Platform / topology | None / HighlyAvailable |
| Evidence collected | 2026-12-21T00:00:00Z |
| Handshake measurement | not run (opt-in: just audit-measure) |
| Assessed by | test-user |
| Tool / catalog | ocp_pqc 0.4.0 / catalog 2026.12.5 |
| Frameworks | NIST SP 800-53 Rev. 5, NIST SP 800-52 Rev. 2, NIST SP 800-131A Rev. 2, NIST IR 8547, FIPS 203, FIPS 204, FIPS 205, OMB M-26-15, RFC 8996 |
| Run | sample |

This report presents evidence mapped to controls. It is not a compliance
determination: the assessor decides. Every check is read-only.

## Summary

| Status | Findings | Meaning |
|---|---:|---|
| FAIL | 30 | Evidence shows the control is not met |
| ERROR | 0 | Evidence could not be read; treated as not met |
| MANUAL | 6 | Configuration looks right but needs a measurement or human review |
| RISK_ACCEPTED | 1 | Not met; covered by an approved, unexpired risk acceptance |
| PASS | 23 | Evidence shows the control is met |
| NOT_APPLICABLE | 4 | Does not apply to this cluster or selected frameworks |

Open findings by severity: critical **1**, high **25**, medium **8**, low **2**.

| Control | Title | Severity | Status | Open findings |
|---|---|---|---|---:|
| PQC-CFG-01 | Cluster TLS profile is set explicitly | low | **OPEN** | 1 |
| PQC-CFG-02 | All components adhere to the cluster TLS profile | medium | **NOT_APPLICABLE** | 0 |
| PQC-DAR-01 | etcd data is encrypted at rest | medium | **RISK_ACCEPTED** | 0 |
| PQC-FIPS-01 | FIPS mode is enabled consistently | high | **NOT_APPLICABLE** | 0 |
| PQC-KEX-01 | Endpoint accepts ML-KEM hybrid key exchange, TLS 1.3 only | high | **OPEN** | 10 |
| PQC-KEX-02 | ML-KEM-1024 key establishment (CNSA 2.0) | high | **NOT_APPLICABLE** | 0 |
| PQC-NET-01 | Pod traffic between nodes is encrypted (OVN IPsec) | medium | **OPEN** | 1 |
| PQC-PKI-01 | Certificates use post-quantum signatures | medium | **OPEN** | 2 |
| PQC-PKI-02 | Certificates meet classical minimum strength | high | **SATISFIED** | 0 |
| PQC-PKI-03 | No expired certificates in trust bundles | low | **OPEN** | 1 |
| PQC-SIG-01 | Image signature trust roots use post-quantum keys | medium | **OPEN** | 1 |
| PQC-SSH-01 | SSH key exchange offers ML-KEM | high | **NEEDS_REVIEW** | 2 |
| PQC-SSH-02 | SSH keys meet classical minimum strength | high | **NEEDS_REVIEW** | 2 |
| PQC-SSH-03 | SSH keys use post-quantum signatures | medium | **OPEN** | 4 |
| PQC-TLS-01 | Control plane accepts TLS 1.3 only | high | **OPEN** | 7 |
| PQC-TLS-02 | Ingress (router) accepts TLS 1.3 only | high | **OPEN** | 1 |
| PQC-TLS-03 | Kubelet accepts TLS 1.3 only | high | **OPEN** | 2 |
| PQC-TLS-04 | TLS 1.2 minimum (no TLS 1.0 or 1.1) | critical | **OPEN** | 1 |
| PQC-TLS-05 | No weak TLS 1.2 cipher suites | high | **OPEN** | 1 |

## Deadlines that apply to open controls

| Date | Source | Requirement | Controls |
|---|---|---|---|
| 2030-01-02 | OMB M-26-15 / EO 14306 | U.S. federal systems: support TLS 1.3 | PQC-KEX-01, PQC-TLS-01, PQC-TLS-02, PQC-TLS-03 |
| 2030-12-31 | EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15 | U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems | PQC-KEX-01, PQC-SSH-01, PQC-TLS-01, PQC-TLS-02, PQC-TLS-03 |
| 2031-12-31 | EO 14412 Sec. 4(b)(iii), implemented by OMB M-26-15 | U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC digital signatures; not national security systems | PQC-PKI-01, PQC-SIG-01, PQC-SSH-03 |
| 2035-12-31 | NIST IR 8547 | Quantum-vulnerable key establishment disallowed under NIST standards after 2035 | PQC-KEX-01, PQC-SSH-01, PQC-TLS-01, PQC-TLS-02, PQC-TLS-03 |
| 2035-12-31 | NIST IR 8547 | RSA, ECDSA and EdDSA signatures disallowed under NIST standards after 2035 | PQC-PKI-01, PQC-SIG-01, PQC-SSH-03 |

## Control details

Every control, in the order of the table above, with every finding behind its status.

### PQC-CFG-01: Cluster TLS profile is set explicitly

Status **OPEN** · Severity **low** · Category Configuration management

- **What is checked:** The APIServer spec.tlsSecurityProfile is set rather than left to the platform default.
- **Why it matters:** An unset profile follows the platform default (Intermediate on both 4.x and 5.x today, so TLS 1.2 stays enabled). Setting a profile explicitly records intent and keeps the platform default from deciding it. Red Hat notes that a named profile's effective settings can still change between releases; only a Custom profile pins exact settings.
- **Impact while open:** The documented baseline and the running configuration can drift apart silently.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| apiserver/cluster | **FAIL** | unset (platform default Intermediate) | explicit profile |  | The effective profile changes when the platform default changes on upgrade |

**How to fix:** Set the profile you intend explicitly (Modern for PQC).
Implementation: ansible-ocp-pqc-remediate Step 4: just tls-api-apply.

```sh
oc get apiserver cluster -o jsonpath='{.spec.tlsSecurityProfile}{"\n"}'
```

- **Disruption:** See PQC-TLS-01.
- **Rollback:** See PQC-TLS-01.
- **References:** NIST SP 800-53 Rev. 5 CM-2 (Baseline configuration); NIST SP 800-53 Rev. 5 CM-6 (Configuration settings)

### PQC-CFG-02: All components adhere to the cluster TLS profile

Status **NOT_APPLICABLE** · Severity **medium** · Category Configuration management

- **What is checked:** APIServer spec.tlsAdherence is StrictAllComponents, where the TLSAdherence feature gate is enabled (Tech Preview on 4.22 and 5.0; otherwise not applicable).
- **Why it matters:** With the default (LegacyAdheringComponentsOnly), components that never honored the cluster profile keep their own TLS settings, so the cluster profile is not a complete statement of what the cluster accepts.
- **Impact if not met:** Some components may accept TLS versions or suites the cluster profile does not allow.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| apiserver/cluster | **NOT_APPLICABLE** | TLSAdherence feature gate not enabled | StrictAllComponents |  |  |

**Remediation (no action needed now):** Set spec.tlsAdherence to StrictAllComponents.
Implementation: Not automated.

```sh
oc patch apiserver cluster --type=merge -p '{"spec":{"tlsAdherence":"StrictAllComponents"}}'
```

- **Disruption:** Components that start honoring the profile restart. Once set, the field can be changed but not removed.
- **Rollback:** Set the field to LegacyAdheringComponentsOnly (it cannot be removed).
- **References:** NIST SP 800-53 Rev. 5 CM-6 (Configuration settings); NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information)

### PQC-DAR-01: etcd data is encrypted at rest

Status **RISK_ACCEPTED** · Severity **medium** · Category Data at rest

- **What is checked:** APIServer spec.encryption.type is aescbc or aesgcm (KMS exists only on Tech Preview clusters), and the Encrypted condition reports EncryptionCompleted on kube-apiserver, openshift-apiserver and the OAuth API server. A requested type with encryption still running fails.
- **Why it matters:** Secrets, config maps, routes and OAuth tokens are stored in etcd. With aescbc or aesgcm, OpenShift uses a 32-byte (256-bit) AES key. AES-256 keeps adequate strength against known quantum attacks.
- **Impact while open:** Without encryption, anyone who obtains an etcd backup or disk image can read every secret in the cluster.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| apiserver/cluster | **RISK_ACCEPTED** | unset (identity: no encryption) | aescbc, aesgcm or KMS, and encryption completed |  |  |

**How to fix:** Enable etcd encryption (aesgcm or aescbc).
Implementation: Not automated.

```sh
oc patch apiserver cluster --type=merge -p '{"spec":{"encryption":{"type":"aesgcm"}}}'
oc get openshiftapiserver -o=jsonpath='{range .items[0].status.conditions[?(@.type=="Encrypted")]}{.reason}{"\n"}{.message}{"\n"}'
oc get kubeapiserver -o=jsonpath='{range .items[0].status.conditions[?(@.type=="Encrypted")]}{.reason}{"\n"}{.message}{"\n"}'
oc get authentication.operator.openshift.io -o=jsonpath='{range .items[0].status.conditions[?(@.type=="Encrypted")]}{.reason}{"\n"}{.message}{"\n"}'
```

- **Disruption:** Red Hat documents no API outage. Encrypting existing resources takes 20 minutes or longer on large clusters, with extra memory use and backup load while it runs. Take an etcd backup before enabling, and do not take another until every Encrypted condition reports EncryptionCompleted. From then on, an etcd backup restores only together with the static pod resources saved with it (cluster-backup.sh saves both): they hold the encryption keys.
- **Rollback:** Set spec.encryption.type to identity; the operators decrypt the data again.
- **References:** NIST SP 800-53 Rev. 5 SC-28(1) (Protection of information at rest (cryptographic protection)); NIST SP 800-53 Rev. 5 SC-12 (Cryptographic key establishment and management)

### PQC-FIPS-01: FIPS mode is enabled consistently

Status **NOT_APPLICABLE** · Severity **high** · Category Cryptographic modules

- **What is checked:** spec.fips of the rendered MachineConfig each pool runs. Scored only when settings require FIPS (pqc_require_fips: true); pools that differ always fail.
- **Why it matters:** Systems that must use FIPS 140-validated cryptography need FIPS mode on every node. FIPS mode and post-quantum key exchange currently conflict. Red Hat states that the OpenShift control plane's ML-KEM key exchange has no FIPS-mode support and that FIPS mode restricts components to approved classical or hybrid curves such as SecP256r1MLKEM768 (https://access.redhat.com/security/pqc/openshift). OpenShift 5.0 documentation says X25519MLKEM768 is not FIPS-approved and that components in FIPS mode ignore it. In Red Hat's FIPS build of Go (golang-fips 000-fips.patch), FIPS mode limits TLS groups to P-256, P-384 and P-521. With FIPS mode on or unknown, PQC-KEX-01 is MANUAL unless a handshake measurement shows what the endpoint accepts. PQC-KEX-02 is never PASS.
- **Impact if not met:** Cryptography on nodes without FIPS mode is not provided by validated modules.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| pool/master | **NOT_APPLICABLE** | disabled | not required (require_fips: false) |  |  |
| pool/worker | **NOT_APPLICABLE** | disabled | not required (require_fips: false) |  |  |

**Remediation (no action needed now):** FIPS mode can only be set at installation. Reinstall with fips: true in install-config.yaml, running a FIPS-capable installation program from a RHEL host that is itself in FIPS mode (see the installation docs for your release).
Implementation: Not automated (installation time only).

- **Disruption:** Requires a new cluster.
- **Rollback:** Not applicable.
- **References:** NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection (FIPS-validated cryptography))

### PQC-KEX-01: Endpoint accepts ML-KEM hybrid key exchange, TLS 1.3 only

Status **OPEN** · Severity **high** · Category Post-quantum key establishment

- **What is checked:** Per surface: TLS 1.3 is the minimum and the configured TLS groups (OpenShift 5.x) include an ML-KEM hybrid group. Configuration alone never passes: without the opt-in measurement (just audit-measure) a surface that could pass is MANUAL, even when the project's reference test saw this component accept X25519MLKEM768 on the same release. With the measurement, the endpoint must accept an ML-KEM hybrid group and refuse every version below TLS 1.3. If the measurement fails, or a refusal is not confirmed, the result is MANUAL. With FIPS mode on or unreadable, an unmeasured surface is MANUAL, because FIPS mode may remove the ML-KEM hybrids (see PQC-FIPS-01); a measured surface is judged by what it accepted, and the note records the FIPS state. A PASS describes key exchange only, not FIPS 140 validation. A PASS means the endpoint accepts ML-KEM, not that every connection uses it: a client that does not offer ML-KEM still gets classical key exchange, and Red Hat states that kube-apiserver's connections to etcd use classical key exchange.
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
Implementation: ansible-ocp-pqc-remediate Steps 1 to 4, in order: just tls-ingress-apply, just tls-kubelet-worker-apply, just tls-kubelet-master-apply, just tls-api-apply.

```sh
openssl s_client -connect <host>:<port> -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep 'Negotiated TLS1.3 group'
```

- **Disruption:** Same as the matching TLS 1.3 control for the surface.
- **Rollback:** Same as the matching TLS 1.3 control for the surface.
- **References:** FIPS 203 FIPS 203 (Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)); NIST IR 8547 Sections 3.2.1 and 4.1.2 (Hybrid key establishment; quantum-vulnerable schemes disallowed after 2035); OMB M-26-15 OMB M-26-15 (High value assets and high-impact systems: PQC key establishment by December 31, 2030); NIST SP 800-53 Rev. 5 SC-12 (Cryptographic key establishment and management); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection)
- **Deadlines:** 2030-01-02: U.S. federal systems: support TLS 1.3 (OMB M-26-15 / EO 14306); 2030-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems (EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15); 2035-12-31: Quantum-vulnerable key establishment disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-KEX-02: ML-KEM-1024 key establishment (CNSA 2.0)

Status **NOT_APPLICABLE** · Severity **high** · Category Post-quantum key establishment

- **What is checked:** Per surface: TLS 1.3 only, the configured TLS groups are ML-KEM-1024 groups only (SecP384r1MLKEM1024), and the TLSGroupPreferences feature gate is enabled so the groups are applied. With the opt-in measurement, any other group the endpoint accepts fails the check. The best result is MANUAL: whether a hybrid group meets CNSA 2.0 is for the authorizing official.
- **Why it matters:** CNSA 2.0 specifies ML-KEM-1024 for key establishment in National Security Systems. The default X25519MLKEM768 group uses ML-KEM-768 and does not meet it. The NSA-authored TLS profile (draft-becker-cnsa2-tls-profile, an informational Internet-Draft) requires pure ML-KEM-1024 and says no other algorithm may be accepted. OpenShift offers no pure ML-KEM-1024 group, only the SecP384r1MLKEM1024 hybrid, so no OpenShift configuration meets that profile as written: whether the hybrid is acceptable is for your authorizing official. This control covers key establishment only; the profile's cipher suite (AES-256) and signature (ML-DSA-87) requirements are not checked here.
- **Impact if not met:** National Security Systems cannot claim CNSA 2.0 key establishment.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| cluster | **NOT_APPLICABLE** |  |  |  | only assessed when framework cnsa_2_0 is selected |

**Remediation (no action needed now):** On OpenShift 5.x with the TLSGroupPreferences feature gate (Tech Preview), use a Custom TLS 1.3 profile whose groups list only SecP384r1MLKEM1024. Confirm hybrid use with your authorizing official. Not available on OpenShift 4.x.
Implementation: Not automated.

- **Disruption:** Same as the matching TLS 1.3 control for the surface.
- **Rollback:** Restore the previous profile.
- **References:** NIST SP 800-53 Rev. 5 SC-12 (Cryptographic key establishment and management)

### PQC-NET-01: Pod traffic between nodes is encrypted (OVN IPsec)

Status **OPEN** · Severity **medium** · Category Data in transit

- **What is checked:** The OVN-Kubernetes IPsec mode in the cluster Network operator configuration. Full encrypts pod traffic between nodes; External encrypts only traffic to hosts outside the cluster; Disabled encrypts nothing. With Full the result is MANUAL: the IKE key exchange is not in the API. Not applicable on a single node or another network type.
- **Why it matters:** Applications often rely on the cluster network instead of encrypting their own traffic. Without IPsec that traffic crosses the node network unencrypted. With IPsec, its key exchange is the next quantum exposure.
- **Impact while open:** Without encryption, anyone on the node network can read or alter pod traffic. With classical IPsec, recorded traffic can be decrypted later.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| network/cluster | **FAIL** | IPsec Disabled | IPsec Full (pod-to-pod traffic between nodes encrypted) |  | Pod traffic between nodes is not encrypted by the platform. If every application encrypts its own traffic, record that as a risk acceptance |

**Known weaknesses**

- **Unencrypted traffic between nodes**: Pod traffic that crosses between nodes travels unencrypted unless the application encrypts it. Anyone with access to the node network can read or alter it. This is a classical exposure, separate from the quantum risk, but it leaves nothing for post-quantum key exchange to protect.

**How to fix:** Enable IPsec Full, or record a risk acceptance if every application encrypts its own traffic.
Implementation: Not automated.

```sh
oc get network.operator cluster -o jsonpath='{.spec.defaultNetwork.ovnKubernetesConfig.ipsecConfig}{"\n"}'
```

- **Disruption:** Enabling IPsec rolls out the ovn-ipsec daemon sets and, on some releases, reboots nodes. It adds encryption overhead to pod traffic between nodes. Read the release documentation first.
- **Rollback:** Set the IPsec mode back to Disabled (the same rollout).
- **References:** NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 SC-8 (Transmission confidentiality and integrity)

### PQC-PKI-01: Certificates use post-quantum signatures

Status **OPEN** · Severity **medium** · Category Public key infrastructure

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

### PQC-PKI-02: Certificates meet classical minimum strength

Status **SATISFIED** · Severity **high** · Category Public key infrastructure

- **What is checked:** Certificates in the platform CA bundles use RSA or DSA keys of at least 2048 bits, elliptic curves of at least 256 bits, and no SHA-1 or MD5 signatures. The 256-bit curve minimum is stricter than NIST's (224 bits).
- **Why it matters:** NIST SP 800-131A Rev. 2 disallows RSA keys below 2048 bits and SHA-1 for signature generation (below the 112-bit security minimum).
- **Impact if not met:** SHA-1 signatures are practically forgeable (collisions shown in 2017). Short RSA keys and small curves give too little margin against classical attack, before any quantum computer.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| openshift-config-managed/kube-apiserver-server-ca | **PASS** | 2 certificate(s), none weak | RSA >= 2048, EC >= P-256, SHA-2 or better |  |  |
| openshift-config/etcd-ca-bundle | **PASS** | 1 certificate(s), none weak | RSA >= 2048, EC >= P-256, SHA-2 or better |  |  |

**Remediation (no action needed now):** Replace the certificate. Custom certificates (named API certificates, the default ingress certificate, a user-provided CA) are yours to reissue; report operator-managed weak certificates to the vendor.
Implementation: Not automated.

- **Disruption:** Depends on the certificate; replacing the ingress or API certificate rolls the router or API server.
- **Rollback:** Restore the previous secret.
- **References:** NIST SP 800-131A Rev. 2 SP 800-131A Rev. 2 (Transitioning the use of cryptographic algorithms and key lengths); NIST SP 800-53 Rev. 5 SC-17 (Public key infrastructure certificates); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection)

### PQC-PKI-03: No expired certificates in trust bundles

Status **OPEN** · Severity **low** · Category Public key infrastructure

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

### PQC-SIG-01: Image signature trust roots use post-quantum keys

Status **OPEN** · Severity **medium** · Category Supply chain

- **What is checked:** The public keys and CA certificates in every ClusterImagePolicy and ImagePolicy, the trust roots CRI-O uses to verify image signatures (including the built-in policy for OpenShift release images on recent releases). Not applicable when no policy exists.
- **Why it matters:** Image signatures prove that a release or application image is what its publisher built. RSA and ECDSA signing keys can be forged with a cryptographically relevant quantum computer, which would let an attacker sign a malicious image that the cluster trusts.
- **Impact while open:** Once such a computer exists, a forged signature could get a malicious image accepted by the nodes.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| openshift/keyData | **FAIL** | RSA-4096 | post-quantum signature key (ML-DSA or SLH-DSA) |  |  |

**Known weaknesses**

- **Quantum-vulnerable signatures**: Shor's algorithm breaks RSA, ECDSA and EdDSA. With a cryptanalytically relevant quantum computer an adversary could forge certificates and impersonate services. NIST IR 8547 deprecates these signatures after 2030 and disallows them after 2035.

**How to fix:** No in-product remediation exists yet: the signing tooling OpenShift verifies (sigstore) and the release signing key are classical. Track as a POA&M item that depends on the vendor.
Implementation: Not available (vendor dependency).

- **Disruption:** Not applicable.
- **Rollback:** Not applicable.
- **Vendor dependency:** no fix is available in this OpenShift release. Track it as a POA&M item.
- **References:** NIST SP 800-53 Rev. 5 SI-7(15) (Code authentication); FIPS 204 FIPS 204 (Module-Lattice-Based Digital Signature Standard (ML-DSA)); NIST IR 8547 Section 4.1.1, Table 2 (RSA, ECDSA, EdDSA deprecated after 2030, disallowed after 2035); NIST SP 800-53 Rev. 5 CA-5 (Plan of action and milestones)
- **Deadlines:** 2031-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC digital signatures; not national security systems (EO 14412 Sec. 4(b)(iii), implemented by OMB M-26-15); 2035-12-31: RSA, ECDSA and EdDSA signatures disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-SSH-01: SSH key exchange offers ML-KEM

Status **NEEDS_REVIEW** · Severity **high** · Category Remote access

- **What is checked:** The key exchange methods sshd offers on one node of each pool. The API does not hold them, so without measurement (just audit-measure) this is MANUAL; the report shows the crypto-policy and any sshd override the rendered MachineConfig sets. Measurement reads the server's own offer (the SSH KEXINIT message) before any login. PASS needs mlkem768x25519-sha256 in the offer.
- **Why it matters:** SSH sessions to nodes (break-glass access, debugging) carry commands and output an operator may consider sensitive. Classical key exchange (curve25519, ECDH, DH) can be broken by a cryptographically relevant quantum computer, so recorded sessions could be decrypted later. mlkem768x25519-sha256 combines ML-KEM-768 (FIPS 203) with X25519. sntrup761x25519-sha512 is post-quantum but not a NIST-standardized algorithm.
- **Impact while open:** Recorded SSH sessions to nodes can be decrypted once such a computer exists ("harvest now, decrypt later").

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| sshd/master | **MANUAL** | crypto-policy not set by MachineConfig (image default) | ML-KEM hybrid offered (mlkem768x25519-sha256) |  | The SSH key exchange a node offers is not in the API: measure with: just audit-measure (reads the server's offer; no login) |
| sshd/worker | **MANUAL** | crypto-policy not set by MachineConfig (image default) | ML-KEM hybrid offered (mlkem768x25519-sha256) |  | The SSH key exchange a node offers is not in the API: measure with: just audit-measure (reads the server's offer; no login) |

**How to fix:** Update to an OpenShift release whose RHCOS sshd offers mlkem768x25519-sha256, or set a crypto-policy that enables it through a MachineConfig. Measure again after the change. Limit SSH access to nodes in the meantime.
Implementation: Not automated.

- **Disruption:** A MachineConfig change drains and reboots every node in the pool, one at a time.
- **Rollback:** Delete the MachineConfig; the pool drains and reboots again.
- **References:** NIST SP 800-53 Rev. 5 AC-17(2) (Remote access protection of confidentiality and integrity using encryption); NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); FIPS 203 FIPS 203 (Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)); NIST IR 8547 Section 4.1.2 (Quantum-vulnerable key establishment)
- **Deadlines:** 2030-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems (EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15); 2035-12-31: Quantum-vulnerable key establishment disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-SSH-02: SSH keys meet classical minimum strength

Status **NEEDS_REVIEW** · Severity **high** · Category Remote access

- **What is checked:** Each SSH public key authorized in the rendered MachineConfig of each pool (usually for the core user), and the host key types a node offers when measured. DSA, and RSA under 2048 bits, fail. Only the key type, size and SHA-256 fingerprint are read; key comments (often an email address) are dropped.
- **Why it matters:** Before the quantum deadline, keys must still meet today's classical minimum. FIPS 186-5 no longer approves DSA for signatures, and NIST SP 800-131A Rev. 2 sets 112-bit security (RSA 2048) as the minimum.
- **Impact while open:** A weak authorized key or host key can be broken with classical computing, giving node access or allowing impersonation of a node.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| sshd/master/host keys | **MANUAL** |  | RSA 2048 bits or more, ECDSA or EdDSA; no DSA |  | Host keys are not in the API: measure with: just audit-measure (reads the server's offer; no login) |
| sshd/worker/host keys | **MANUAL** |  | RSA 2048 bits or more, ECDSA or EdDSA; no DSA |  | Host keys are not in the API: measure with: just audit-measure (reads the server's offer; no login) |
| sshd/master/core key SHA256:jog6QUNT/+X2 | **PASS** | ssh-ed25519 256-bit | RSA 2048 bits or more, ECDSA or EdDSA; no DSA |  |  |
| sshd/worker/core key SHA256:jog6QUNT/+X2 | **PASS** | ssh-ed25519 256-bit | RSA 2048 bits or more, ECDSA or EdDSA; no DSA |  |  |

**How to fix:** Replace weak keys in the MachineConfig that sets sshAuthorizedKeys (99-<pool>-ssh) with Ed25519, ECDSA or RSA 3072+ keys.
Implementation: Not automated.

```sh
oc get machineconfig 99-worker-ssh -o jsonpath='{.spec.config.passwd.users[*].sshAuthorizedKeys}'
```

- **Disruption:** Changing sshAuthorizedKeys alone is applied without a node reboot by the Machine Config Operator.
- **Rollback:** Restore the previous key list in the same MachineConfig.
- **References:** NIST SP 800-53 Rev. 5 IA-5(2) (Public key-based authentication); NIST SP 800-131A Rev. 2 Section 3, Table 2 (Digital signature key lengths)

### PQC-SSH-03: SSH keys use post-quantum signatures

Status **OPEN** · Severity **medium** · Category Remote access

- **What is checked:** Whether each authorized key and each offered host key type uses a post-quantum signature algorithm (ML-DSA or SLH-DSA). Host keys need measurement.
- **Why it matters:** RSA, ECDSA and EdDSA SSH keys can be forged with a cryptographically relevant quantum computer. NIST IR 8547 deprecates them after 2030 and disallows them after 2035. Unlike key exchange, this is not a risk for recorded sessions; it is a deadline for replacement.
- **Impact while open:** Once such a computer exists, an attacker could impersonate a node to an operator or log in with a forged key.

| Subject | Status | Observed | Expected | Evidence | Note |
|---|---|---|---|---|---|
| sshd/master/core key SHA256:jog6QUNT/+X2 | **FAIL** | ssh-ed25519 256-bit | post-quantum signature key (ML-DSA or SLH-DSA) |  |  |
| sshd/worker/core key SHA256:jog6QUNT/+X2 | **FAIL** | ssh-ed25519 256-bit | post-quantum signature key (ML-DSA or SLH-DSA) |  |  |
| sshd/master/host keys | **MANUAL** |  | post-quantum signature key (ML-DSA or SLH-DSA) |  | Host keys are not in the API: measure with: just audit-measure (reads the server's offer; no login) |
| sshd/worker/host keys | **MANUAL** |  | post-quantum signature key (ML-DSA or SLH-DSA) |  | Host keys are not in the API: measure with: just audit-measure (reads the server's offer; no login) |

**Known weaknesses**

- **Quantum-vulnerable signatures**: Shor's algorithm breaks RSA, ECDSA and EdDSA. With a cryptanalytically relevant quantum computer an adversary could forge certificates and impersonate services. NIST IR 8547 deprecates these signatures after 2030 and disallows them after 2035.

**How to fix:** No in-product remediation exists yet: RHCOS sshd has no post-quantum key type. Track as a plan of action and milestone (POA&M) item that depends on the vendor.
Implementation: Not available (vendor dependency).

- **Disruption:** Not applicable.
- **Rollback:** Not applicable.
- **Vendor dependency:** no fix is available in this OpenShift release. Track it as a POA&M item.
- **References:** FIPS 204 FIPS 204 (Module-Lattice-Based Digital Signature Standard (ML-DSA)); NIST IR 8547 Section 4.1.1, Table 2 (RSA, ECDSA, EdDSA deprecated after 2030, disallowed after 2035); NIST SP 800-53 Rev. 5 IA-5(2) (Public key-based authentication); NIST SP 800-53 Rev. 5 CA-5 (Plan of action and milestones)
- **Deadlines:** 2031-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC digital signatures; not national security systems (EO 14412 Sec. 4(b)(iii), implemented by OMB M-26-15); 2035-12-31: RSA, ECDSA and EdDSA signatures disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-TLS-01: Control plane accepts TLS 1.3 only

Status **OPEN** · Severity **high** · Category Data in transit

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
Implementation: ansible-ocp-pqc-remediate Step 4: just tls-api-apply.

```sh
oc get apiserver cluster -o yaml > apiserver-before.yaml
oc patch apiserver cluster --type=merge -p '{"spec":{"tlsSecurityProfile":{"type":"Modern","modern":{}}}}'
```

- **Disruption:** Every control-plane component rolls out (minutes of API unavailability on single-node clusters). Kubelet and crio-metrics-proxy TLS settings follow the APIServer profile unless a KubeletConfig sets one, so every pool's rendered configuration changes and its nodes are drained and rebooted (observed on 4.22; the same templates exist in 5.0). Clients, load balancer health checks and integrations that only speak TLS 1.2 to the API stop working. Take an etcd backup first.
- **Rollback:** Restore the previous profile from apiserver-before.yaml (or set spec.tlsSecurityProfile back). Rollback causes the same rollout and reboots. If the API is unreachable, use section 2 of break-glass.txt and the recovery guide of ansible-ocp-pqc-remediate (docs/BREAK-GLASS.md).
- **References:** NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection); NIST SP 800-53 Rev. 5 CM-6 (Configuration settings); NIST SP 800-52 Rev. 2 Section 3.1 (TLS 1.3 support required since January 1, 2024; TLS 1.2 may be disabled where not needed for interoperability (NIST does not require TLS 1.3 only)); NIST IR 8547 Section 4.1.2, Table 4 (Quantum-vulnerable key establishment deprecated after 2030, disallowed after 2035); OMB M-26-15 OMB M-26-15 (Federal systems must support TLS 1.3 by January 2, 2030)
- **Deadlines:** 2030-01-02: U.S. federal systems: support TLS 1.3 (OMB M-26-15 / EO 14306); 2030-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems (EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15); 2035-12-31: Quantum-vulnerable key establishment disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-TLS-02: Ingress (router) accepts TLS 1.3 only

Status **OPEN** · Severity **high** · Category Data in transit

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
Implementation: ansible-ocp-pqc-remediate Step 1: just tls-ingress-apply.

```sh
oc get ingresscontroller <name> -n openshift-ingress-operator -o yaml > ingress-before.yaml
oc patch ingresscontroller <name> -n openshift-ingress-operator --type=merge -p '{"spec":{"tlsSecurityProfile":{"type":"Modern","modern":{}}}}'
```

- **Disruption:** Router pods are replaced in a rolling update (one at a time with the default two replicas). Clients that cannot speak TLS 1.3 (old browsers, old Java or embedded clients) can no longer connect to routes. Passthrough routes are not affected: their TLS ends in the pod.
- **Rollback:** Restore the previous spec.tlsSecurityProfile from ingress-before.yaml.
- **References:** NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection); NIST SP 800-52 Rev. 2 Section 3.1 (TLS 1.3 support required since January 1, 2024; TLS 1.2 may be disabled where not needed for interoperability (NIST does not require TLS 1.3 only)); NIST IR 8547 Section 4.1.2, Table 4 (Quantum-vulnerable key establishment deprecated after 2030, disallowed after 2035); OMB M-26-15 OMB M-26-15 (Federal systems must support TLS 1.3 by January 2, 2030)
- **Deadlines:** 2030-01-02: U.S. federal systems: support TLS 1.3 (OMB M-26-15 / EO 14306); 2030-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems (EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15); 2035-12-31: Quantum-vulnerable key establishment disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-TLS-03: Kubelet accepts TLS 1.3 only

Status **OPEN** · Severity **high** · Category Data in transit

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
Implementation: ansible-ocp-pqc-remediate Steps 2 (compute) and 3 (control plane): just tls-kubelet-worker-apply, just tls-kubelet-master-apply.

```sh
oc label mcp <pool> pools.operator.machineconfiguration.openshift.io/<pool>=   # custom pools only, if missing
oc apply -f kubeletconfig-<pool>.yaml   # spec.tlsSecurityProfile: {type: Modern, modern: {}}
```

- **Disruption:** The Machine Config Operator drains and reboots every node in the pool, one at a time (maxUnavailable). PodDisruptionBudgets that allow zero disruptions stall the drain.
- **Rollback:** Delete the KubeletConfig you created, or restore the patched one. This causes the same rolling reboot.
- **References:** NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection); NIST SP 800-52 Rev. 2 Section 3.1 (TLS 1.3 support required since January 1, 2024; TLS 1.2 may be disabled where not needed for interoperability (NIST does not require TLS 1.3 only)); NIST IR 8547 Section 4.1.2, Table 4 (Quantum-vulnerable key establishment deprecated after 2030, disallowed after 2035); OMB M-26-15 OMB M-26-15 (Federal systems must support TLS 1.3 by January 2, 2030)
- **Deadlines:** 2030-01-02: U.S. federal systems: support TLS 1.3 (OMB M-26-15 / EO 14306); 2030-12-31: U.S. federal high value assets and high-impact systems (M-26-15 also prioritizes systems with highly sensitive data): PQC key establishment; not national security systems (EO 14412 Sec. 4(b)(ii), implemented by OMB M-26-15); 2035-12-31: Quantum-vulnerable key establishment disallowed under NIST standards after 2035 (NIST IR 8547)

### PQC-TLS-04: TLS 1.2 minimum (no TLS 1.0 or 1.1)

Status **OPEN** · Severity **critical** · Category Data in transit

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
Implementation: ansible-ocp-pqc-remediate Steps 1 to 4, in order: just tls-ingress-apply, just tls-kubelet-worker-apply, just tls-kubelet-master-apply, just tls-api-apply.

```sh
oc get apiserver cluster -o jsonpath='{.spec.tlsSecurityProfile}'
```

- **Disruption:** Same as the matching TLS 1.3 control for the surface.
- **Rollback:** Same as the matching TLS 1.3 control for the surface.
- **References:** NIST SP 800-52 Rev. 2 Section 3.1 (TLS 1.0 not allowed and TLS 1.1 discouraged for government-only servers); RFC 8996 RFC 8996 (Deprecating TLS 1.0 and TLS 1.1); NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 CM-6 (Configuration settings)

### PQC-TLS-05: No weak TLS 1.2 cipher suites

Status **OPEN** · Severity **high** · Category Data in transit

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
Implementation: ansible-ocp-pqc-remediate Steps 1 to 4, in order: just tls-ingress-apply, just tls-kubelet-worker-apply, just tls-kubelet-master-apply, just tls-api-apply.

- **Disruption:** Same as the matching TLS 1.3 control for the surface.
- **Rollback:** Same as the matching TLS 1.3 control for the surface.
- **References:** NIST SP 800-52 Rev. 2 Section 3.3.1 (Cipher suite selection); NIST SP 800-131A Rev. 2 Tables 1 and 5 (3DES encryption and PKCS#1 v1.5 key transport disallowed after 2023); NIST SP 800-53 Rev. 5 SC-8(1) (Cryptographic protection of transmitted information); NIST SP 800-53 Rev. 5 SC-13 (Cryptographic protection)

## Risk accepted

| Finding | Reason | Approved by | Ticket | Expires |
|---|---|---|---|---|
| PQC-DAR-01:apiserver/cluster | Encryption at rest is scheduled for the next change window. | Test approver | TEST-1 | 2099-12-31 |

## Framework profiles (dated)

Each profile judges the cryptography in `cbom.json` against one framework's
dates, as of 2026-12-21. Wording is this tool's summary of the
source; check the cited section before relying on it. "Needs evidence" means
the inventory does not show the algorithm in use: it is never counted as
meeting the framework.

| Profile | Worst result | Counts | Next change |
|---|---|---|---|
| [NIST IR 8547 transition to post-quantum cryptography](#profile-nist-ir-8547) | needs evidence | needs evidence: 9; approved: 21 | 2031-01-01: 21 → deprecated |
| [U.S. federal PQC migration (OMB M-26-15, EO 14412)](#profile-us-federal) | needs evidence | needs evidence: 9; migrate by the deadline: 22; meets: 9 | 2030-01-03: 1 → past the deadline |
| [BSI TR-02102 (Germany) cryptographic recommendations](#profile-bsi-tr-02102) | not recommended | not recommended: 40; needs review: 19; recommended: 77 | 2032-01-01: 47 → not recommended |
| [EU PQC roadmap, high-risk use cases](#profile-eu-pqc-high-risk) | needs evidence | needs evidence: 9; transition due: 21 | 2031-01-01: 21 → not to be used alone |

### <a id="profile-nist-ir-8547"></a>NIST IR 8547 transition to post-quantum cryptography

- Source: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (Final, October 2026, checked 2026-12-22)
- Binding: NIST guidance for NIST standards. "Deprecated" means usable with accepted risk; "disallowed" means no longer allowed under NIST standards and guidelines.
- Applies to: Systems that follow NIST standards, including U.S. federal systems. Earlier federal deadlines apply to high value assets and high-impact systems (see the us-federal profile).
- Coming changes: 2031-01-01: 21 → deprecated

| Result | Kind | Algorithm or item | Where | Next change | Source | Note |
|---|---|---|---|---|---|---|
| needs evidence | key-exchange | TLS 1.3 groups (not in the evidence) | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | no rule: evidence missing | The endpoint uses its built-in TLS groups, which the inventory does not record. |
| approved | certificate-signature | ecdsa-with-SHA256 | certificate CN=test-ec-ca | 2031-01-01: deprecated | Section 4.1.1, Table 2 | Quantum-vulnerable signature: deprecated after 2030, disallowed after 2035. The signing key's size is judged on the issuer's own certificate. |
| approved | certificate-signature | sha256WithRSAEncryption | certificate CN=test-expired-ca, certificate CN=test-rsa-ca | 2031-01-01: deprecated | Section 4.1.1, Table 2 | Quantum-vulnerable signature: deprecated after 2030, disallowed after 2035. The signing key's size is judged on the issuer's own certificate. |
| approved | key-exchange | ECDHE (curve not recorded) | etcd, ingress/default, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master and 4 more | 2031-01-01: deprecated | Section 4.1.2, Table 4 | Quantum-vulnerable key establishment: deprecated after 2030, disallowed after 2035. The TLS 1.2 groups are not in the evidence. |
| approved | key-exchange | RSA key transport | ingress/default | 2031-01-01: deprecated | Section 4.1.2, Table 4 | Quantum-vulnerable key establishment: deprecated after 2030, disallowed after 2035. |
| approved | public-key | EC secp256r1 | certificate CN=test-ec-ca | 2031-01-01: deprecated | Section 4.1.1, Table 2 | ECDSA or RSA with at least 112-bit classical strength: deprecated after 2030, disallowed after 2035. Weaker keys are outside this table; see PQC-PKI-02. |
| approved | public-key | Ed25519 | sshd/master, sshd/worker | 2031-01-01: deprecated | Section 4.1.1, Table 2 | EdDSA with at least 128-bit classical strength: deprecated after 2030, disallowed after 2035. |
| approved | public-key | RSA-2048 | certificate CN=test-expired-ca, certificate CN=test-rsa-ca | 2031-01-01: deprecated | Section 4.1.1, Table 2 | ECDSA or RSA with at least 112-bit classical strength: deprecated after 2030, disallowed after 2035. Weaker keys are outside this table; see PQC-PKI-02. |
| approved | public-key | RSA-4096 | image-policy/openshift | 2031-01-01: deprecated | Section 4.1.1, Table 2 | ECDSA or RSA with at least 112-bit classical strength: deprecated after 2030, disallowed after 2035. Weaker keys are outside this table; see PQC-PKI-02. |

### <a id="profile-us-federal"></a>U.S. federal PQC migration (OMB M-26-15, EO 14412)

- Source: [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) (June 24, 2026, checked 2026-12-22); [Executive Order 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/) (June 2026, checked 2026-12-22)
- Binding: Mandatory for U.S. federal agencies. The key-establishment and signature deadlines apply to high value assets (HVAs), high-impact systems and other systems an agency prioritizes. Other systems complete migration by 2035. Does not apply to national security systems.
- Applies to: U.S. federal HVAs and high-impact systems. Not national security systems.
- Coming changes: 2030-01-03: 1 → past the deadline; 2031-01-01: 12 → past the deadline; 2032-01-01: 9 → past the deadline

| Result | Kind | Algorithm or item | Where | Next change | Source | Note |
|---|---|---|---|---|---|---|
| needs evidence | key-exchange | TLS 1.3 groups (not in the evidence) | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | no rule: evidence missing | The endpoint uses its built-in TLS groups, which the inventory does not record. |
| migrate by the deadline | certificate-signature | ecdsa-with-SHA256 | certificate CN=test-ec-ca | 2032-01-01: past the deadline | M-26-15 Phase 4 (2031); EO 14412 Sec. 4(b)(iii) | Migrate digital signatures to PQC by December 31, 2031. |
| migrate by the deadline | certificate-signature | sha256WithRSAEncryption | certificate CN=test-expired-ca, certificate CN=test-rsa-ca | 2032-01-01: past the deadline | M-26-15 Phase 4 (2031); EO 14412 Sec. 4(b)(iii) | Migrate digital signatures to PQC by December 31, 2031. |
| migrate by the deadline | key-exchange | ECDHE (curve not recorded) | etcd, ingress/default, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master and 4 more | 2031-01-01: past the deadline | M-26-15 Phase 3 (2028-2030); EO 14412 Sec. 4(b)(ii) | Migrate key establishment to PQC by December 31, 2030. The TLS 1.2 groups are not in the evidence. |
| migrate by the deadline | key-exchange | RSA key transport | ingress/default | 2031-01-01: past the deadline | M-26-15 Phase 3 (2028-2030); EO 14412 Sec. 4(b)(ii) | Migrate key establishment to PQC by December 31, 2030. |
| migrate by the deadline | public-key | EC secp256r1 | certificate CN=test-ec-ca | 2032-01-01: past the deadline | M-26-15 Phase 4 (2031); EO 14412 Sec. 4(b)(iii) | Migrate digital signatures to PQC by December 31, 2031. |
| migrate by the deadline | public-key | Ed25519 | sshd/master, sshd/worker | 2032-01-01: past the deadline | M-26-15 Phase 4 (2031); EO 14412 Sec. 4(b)(iii) | Migrate digital signatures to PQC by December 31, 2031. |
| migrate by the deadline | public-key | RSA-2048 | certificate CN=test-expired-ca, certificate CN=test-rsa-ca | 2032-01-01: past the deadline | M-26-15 Phase 4 (2031); EO 14412 Sec. 4(b)(iii) | Migrate digital signatures to PQC by December 31, 2031. |
| migrate by the deadline | public-key | RSA-4096 | image-policy/openshift | 2032-01-01: past the deadline | M-26-15 Phase 4 (2031); EO 14412 Sec. 4(b)(iii) | Migrate digital signatures to PQC by December 31, 2031. |
| migrate by the deadline | tls-support | TLS 1.3 support | ingress/default | 2030-01-03: past the deadline | M-26-15 Section 4 (EO 14306) | Agencies must support TLS 1.3 no later than January 2, 2030. |
| meets | tls-support | TLS 1.3 support | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | M-26-15 Section 4 (EO 14306) | TLS 1.3 is supported. |

### <a id="profile-bsi-tr-02102"></a>BSI TR-02102 (Germany) cryptographic recommendations

- Source: [BSI TR-02102-1 (Cryptographic Mechanisms, Recommendations and Key Lengths)](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html) (2026-01 (January 23, 2026), checked 2026-12-22); [BSI TR-02102-2 (Use of TLS)](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html) (2026-01, checked 2026-12-22)
- Binding: Technical guideline from Germany's Federal Office for Information Security (BSI). Recommendations, not law; often required by German federal and regulated-sector contracts.
- Applies to: Systems that follow BSI recommendations.
- Coming changes: 2032-01-01: 47 → not recommended; 2036-01-01: 3 → not recommended

| Result | Kind | Algorithm or item | Where | Next change | Source | Note |
|---|---|---|---|---|---|---|
| not recommended | certificate-signature | sha256WithRSAEncryption | certificate CN=test-expired-ca, certificate CN=test-rsa-ca |  | TR-02102-2 Table 12 and note; TR-02102-1 Table 5.4 | RSA with PKCS#1 v1.5 padding (sha256WithRSAEncryption and similar) was recommended only up to 2025. |
| not recommended | key-exchange | RSA key transport | ingress/default |  | TR-02102-2 Tables 6 and 10 | Not in BSI's list. X25519 and X25519MLKEM768 are not listed; neither is RSA key transport or DHE with an unlisted group. |
| not recommended | public-key | Ed25519 | sshd/master, sshd/worker |  | TR-02102-2 Section 3.6; TR-02102-1 Section 5.3 | Not in BSI's lists (for example Ed25519, DSA, or an unlisted curve). |
| not recommended | public-key | RSA-2048 | certificate CN=test-expired-ca, certificate CN=test-rsa-ca |  | TR-02102-1 Section 5.3.1; TR-02102-2 Table 14 | RSA keys must be at least 3000 bits (required since 2023). |
| not recommended | tls-suite | TLS_CHACHA20_POLY1305_SHA256 | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | TR-02102-2 Section 3.4.4, Table 13 | Not in BSI's list (TLS_CHACHA20_POLY1305_SHA256 is not listed). |
| not recommended | tls-suite | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | TR-02102-2 Section 3.3.1, Tables 3 to 5 | Not in BSI's lists (for example ChaCha20, SHA-1 MAC, RSA key transport or 3DES suites). |
| not recommended | tls-suite | TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | TR-02102-2 Section 3.3.1, Tables 3 to 5 | Not in BSI's lists (for example ChaCha20, SHA-1 MAC, RSA key transport or 3DES suites). |
| not recommended | tls-suite | TLS_RSA_WITH_3DES_EDE_CBC_SHA | ingress/default |  | TR-02102-2 Section 3.3.1, Tables 3 to 5 | Not in BSI's lists (for example ChaCha20, SHA-1 MAC, RSA key transport or 3DES suites). |
| not recommended | tls-suite | TLS_RSA_WITH_AES_128_CBC_SHA | ingress/default |  | TR-02102-2 Section 3.3.1, Tables 3 to 5 | Not in BSI's lists (for example ChaCha20, SHA-1 MAC, RSA key transport or 3DES suites). |
| not recommended | tls-version | TLS 1.1 | ingress/default |  | TR-02102-2 Section 3.2 | TLS 1.0 and 1.1 are not recommended. |
| needs review | key-exchange | ECDHE (curve not recorded) | etcd, ingress/default, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master and 4 more |  | TR-02102-2 Table 6 | BSI lists some curves and not others; the curve is not in the evidence. The TLS 1.2 groups are not in the evidence. |
| needs review | key-exchange | TLS 1.3 groups (not in the evidence) | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | no rule: evidence missing | The endpoint uses its built-in TLS groups, which the inventory does not record. |
| recommended | certificate-signature | ecdsa-with-SHA256 | certificate CN=test-ec-ca | 2036-01-01: not recommended | TR-02102-2 Table 12; TR-02102-1 Section 2.1 | Classical signatures are recommended until the end of 2035. ECDSA with SHA-1 is not listed. |
| recommended | public-key | EC secp256r1 | certificate CN=test-ec-ca | 2036-01-01: not recommended | TR-02102-2 Section 3.6.2 and Table 14; TR-02102-1 Table B.3 | Brainpool curves are preferred; the NIST P curves may be used when they are not available. |
| recommended | public-key | RSA-4096 | image-policy/openshift | 2036-01-01: not recommended | TR-02102-1 Section 5.3.1; TR-02102-2 Table 14 | RSA modulus of at least 3000 bits; signatures recommended until the end of 2035. |
| recommended | tls-suite | TLS_AES_128_GCM_SHA256 | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | TR-02102-2 Section 3.4.4, Table 13 |  |
| recommended | tls-suite | TLS_AES_256_GCM_SHA384 | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | TR-02102-2 Section 3.4.4, Table 13 |  |
| recommended | tls-suite | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more | 2032-01-01: not recommended | TR-02102-2 Section 3.3.1.1, Table 3 | CBC suites only with the Encrypt-then-MAC extension (not checked here). |
| recommended | tls-suite | TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more | 2032-01-01: not recommended | TR-02102-2 Section 3.3.1.1, Table 3 | CBC suites only with the Encrypt-then-MAC extension (not checked here). |
| recommended | tls-suite | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | etcd, ingress/default, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master and 4 more | 2032-01-01: not recommended | TR-02102-2 Section 3.3.1.1, Table 3 | CBC suites only with the Encrypt-then-MAC extension (not checked here). |
| recommended | tls-suite | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more | 2032-01-01: not recommended | TR-02102-2 Section 3.3.1.1, Table 3 | CBC suites only with the Encrypt-then-MAC extension (not checked here). |
| recommended | tls-version | TLS 1.2 | etcd, ingress/default, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master and 4 more | 2032-01-01: not recommended | TR-02102-2 Section 3.2, Table 2 | TLS 1.2 is recommended only until the end of 2031. |
| recommended | tls-version | TLS 1.3 | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | TR-02102-2 Section 3.2, Table 2 |  |

### <a id="profile-eu-pqc-high-risk"></a>EU PQC roadmap, high-risk use cases

- Source: [A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) (Part 1, version 1.1 (11.06.2025), checked 2026-12-22); [EU Roadmap on PQC, Frequently Asked Questions (NIS Cooperation Group)](https://ec.europa.eu/newsroom/dae/redirection/document/132120) (15.04.2026, checked 2026-12-22)
- Binding: Coordinated roadmap of the EU Member States (NIS Cooperation Group), following Commission Recommendation (EU) 2024/1101. A recommendation, not law.
- Applies to: Systems your risk assessment classes as high-risk under the roadmap.
- Coming changes: 2031-01-01: 21 → not to be used alone

| Result | Kind | Algorithm or item | Where | Next change | Source | Note |
|---|---|---|---|---|---|---|
| needs evidence | key-exchange | TLS 1.3 groups (not in the evidence) | etcd, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master, kubelet/worker and 3 more |  | no rule: evidence missing | The endpoint uses its built-in TLS groups, which the inventory does not record. |
| transition due | certificate-signature | ecdsa-with-SHA256 | certificate CN=test-ec-ca | 2031-01-01: not to be used alone | Roadmap Section 4.1; Section 4.2, Milestone 2 (31.12.2030) | Quantum-vulnerable public-key mechanisms shall not be used stand-alone after the end of 2030 for high-risk use cases. |
| transition due | certificate-signature | sha256WithRSAEncryption | certificate CN=test-expired-ca, certificate CN=test-rsa-ca | 2031-01-01: not to be used alone | Roadmap Section 4.1; Section 4.2, Milestone 2 (31.12.2030) | Quantum-vulnerable public-key mechanisms shall not be used stand-alone after the end of 2030 for high-risk use cases. |
| transition due | key-exchange | ECDHE (curve not recorded) | etcd, ingress/default, kube-apiserver, kube-controller-manager, kube-scheduler, kubelet/master and 4 more | 2031-01-01: not to be used alone | Roadmap Section 4.1; Section 4.2, Milestone 2 (31.12.2030) | Quantum-vulnerable public-key mechanisms shall not be used stand-alone after the end of 2030 for high-risk use cases. A server that also offers this group lets clients use it stand-alone. The TLS 1.2 groups are not in the evidence. |
| transition due | key-exchange | RSA key transport | ingress/default | 2031-01-01: not to be used alone | Roadmap Section 4.1; Section 4.2, Milestone 2 (31.12.2030) | Quantum-vulnerable public-key mechanisms shall not be used stand-alone after the end of 2030 for high-risk use cases. A server that also offers this group lets clients use it stand-alone. |
| transition due | public-key | EC secp256r1 | certificate CN=test-ec-ca | 2031-01-01: not to be used alone | Roadmap Section 4.1; Section 4.2, Milestone 2 (31.12.2030) | Quantum-vulnerable public-key mechanisms shall not be used stand-alone after the end of 2030 for high-risk use cases. |
| transition due | public-key | Ed25519 | sshd/master, sshd/worker | 2031-01-01: not to be used alone | Roadmap Section 4.1; Section 4.2, Milestone 2 (31.12.2030) | Quantum-vulnerable public-key mechanisms shall not be used stand-alone after the end of 2030 for high-risk use cases. |
| transition due | public-key | RSA-2048 | certificate CN=test-expired-ca, certificate CN=test-rsa-ca | 2031-01-01: not to be used alone | Roadmap Section 4.1; Section 4.2, Milestone 2 (31.12.2030) | Quantum-vulnerable public-key mechanisms shall not be used stand-alone after the end of 2030 for high-risk use cases. |
| transition due | public-key | RSA-4096 | image-policy/openshift | 2031-01-01: not to be used alone | Roadmap Section 4.1; Section 4.2, Milestone 2 (31.12.2030) | Quantum-vulnerable public-key mechanisms shall not be used stand-alone after the end of 2030 for high-risk use cases. |

## Readiness (not scored)

| Check | Subject | Status | Observed | Note |
|---|---|---|---|---|
| PQC-OPS-01 Cluster operators are settled | clusteroperators | PASS | 2 settled |  |
| PQC-OPS-02 Custom MachineConfigPools carry their selector label | pool/master | PASS | label present |  |
| PQC-OPS-02 Custom MachineConfigPools carry their selector label | pool/worker | PASS | label present |  |
| PQC-OPS-03 Control-plane nodes accept an SSH key | sshd/master/break-glass | PASS | 1 authorized | Read from the API, not a login. Prove the login with ansible-ocp-pqc-remediate: just ssh-verify |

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

### SSH keys in rendered MachineConfigs

| Pool | User | Type | Bits | Fingerprint | Crypto-policy |
|---|---|---|---:|---|---|
| master | core | ssh-ed25519 | 256 | SHA256:jog6QUNT/+X2S+0cDsJWEftgEid8ZFeZl6MQt75cxZY | image default |
| worker | core | ssh-ed25519 | 256 | SHA256:jog6QUNT/+X2S+0cDsJWEftgEid8ZFeZl6MQt75cxZY | image default |

### Image signature trust roots

| Policy | Type | Trust root | Key | Post-quantum |
|---|---|---|---|---|
| openshift | PublicKey | keyData | RSA-4096 | no |

Pod network encryption: OVN IPsec Disabled.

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
| network | yes |  |
| clusterimagepolicies | yes |  |
| imagepolicies | yes |  |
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
