# Changelog

## Unreleased

- PQC-KEX-01 and PQC-KEX-02 report MANUAL, never PASS, when FIPS mode is on
  or unreadable. Red Hat's FIPS build of Go allows only P-256, P-384 and
  P-521, and Red Hat states control-plane ML-KEM is not supported in FIPS
  mode, so a configuration-based PASS could be false.
- PQC-TLS-04 renamed "TLS 1.2 minimum (no TLS 1.0 or 1.1)". It is the
  classical baseline; passing results below TLS 1.3 are marked not PQC-ready.
- PQC-TLS-05 and the weakness notes now say which flagged suites NIST
  disallows (3DES, PKCS#1 v1.5 RSA key transport) and which it still permits
  (CBC, HMAC-SHA1).
- PQC-FIPS-01 no longer claims FIPS clusters use SecP256r1MLKEM768.
- Reports: "Controls met" is now "Checks passed", with control titles and notes.

## 0.1.0

- Read-only audit of OpenShift 4.x and 5.x PQC posture: TLS minimums per
  surface (control plane, ingress, kubelet), legacy protocols, weak suites,
  ML-KEM key exchange, CNSA 2.0 (optional), TLS profile and adherence
  configuration, FIPS mode, etcd encryption at rest, certificate signatures,
  strength and expiry.
- Reports: HTML, Markdown, JSON, CSV, POA&M CSV, evidence and a break-glass
  restore point per run. Run comparison.
- Access check through SelfSubjectAccessReview; read-only auditor RBAC.
