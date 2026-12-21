# Changelog

## 0.1.0

- Read-only audit of OpenShift 4.x and 5.x PQC posture: TLS minimums per
  surface (control plane, ingress, kubelet), legacy protocols, weak suites,
  ML-KEM key exchange, CNSA 2.0 (optional), TLS profile and adherence
  configuration, FIPS mode, etcd encryption at rest, certificate signatures,
  strength and expiry.
- Reports: HTML, Markdown, JSON, CSV, POA&M CSV, evidence and a break-glass
  restore point per run. Run comparison.
- Access check through SelfSubjectAccessReview; read-only auditor RBAC.
