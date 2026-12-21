# v1k0d3n.ocp_pqc

Roles and filters behind the playbooks in this repository. See the repository
README for usage.

| Role | Does |
|---|---|
| `access_check` | Asks the cluster which required reads (and writes) the current identity may perform |
| `discover` | Reads the cluster objects the assessment needs (read-only) |
| `assess` | Evaluates the control catalog against the facts; applies risk acceptances |
| `report` | Writes JSON, Markdown, HTML, CSV and POA&M outputs |

The control catalog, platform data, vulnerability notes and framework list are
in `roles/assess/files/`.
