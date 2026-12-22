# v1k0d3n.ocp_pqc

Roles, modules and filters behind the playbooks in this repository. See the
repository README for usage.

| Role | Does |
|---|---|
| `access_check` | Asks the cluster which required reads the current identity may perform (and, with `pqc_access_profile: remediate`, the writes the report's fixes need) |
| `discover` | Reads the cluster objects the assessment needs (read-only) |
| `measure` | Opt-in: measures what TLS endpoints and sshd accept (no login, no completed handshake) |
| `assess` | Evaluates the control catalog against the facts, applies risk acceptances, builds the CBOM and judges the dated profiles |
| `report` | Writes HTML, Markdown, JSON, CSV, POA&M, break-glass, CBOM and the SHA-256 manifest |
| `compare` | Compares two runs: resolved, regressed, new, still open |

| Module | Does |
|---|---|
| `pqc_measure` | Probes TLS and SSH endpoints (Python standard library only) |

The control catalog, platform data, vulnerability notes, framework list and
dated profiles are in `roles/assess/files/`.
