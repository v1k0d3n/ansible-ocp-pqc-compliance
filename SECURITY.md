# Security

## Report a vulnerability

Report privately through GitHub: **Security** tab → **Report a
vulnerability**. Do not open a public issue.

Include the version (commit), what you ran, and what happened. Remove cluster
names, hostnames, IP addresses, tokens and certificates first.

## What counts

- The audit reports PASS (or "resolved") when the cluster is not compliant.
- A playbook changes the cluster. The audit is read-only by design.
- Secret material (tokens, keys, secret data) ends up in a report.
- A remediation or break-glass command in the docs that can break a cluster.

## Never share reports publicly

Reports and evidence name your cluster, its hosts and its weaknesses. Keep
them private.
