# Authentication

The playbooks use the standard Kubernetes client settings. Pick one method.

## Workstation: your own login

```sh
oc login --web https://api.<cluster>:6443      # browser (SSO)
oc login https://api.<cluster>:6443 -u <user>  # password identity provider
```

This writes `~/.kube/config`. The playbooks use its current context.

To use another kubeconfig or context:

```sh
export K8S_AUTH_KUBECONFIG=/path/to/kubeconfig
export K8S_AUTH_CONTEXT=<context>
```

## Dedicated read-only auditor (recommended)

1. A cluster administrator creates the identity:

   ```sh
   oc apply -f rbac/auditor.yaml
   ```

2. Create a short-lived token:

   ```sh
   oc create token pqc-auditor -n pqc-audit --duration=8h
   ```

3. Use it:

   ```sh
   oc login --token=<token> --server=https://api.<cluster>:6443
   ```

   Or without touching your kubeconfig:

   ```sh
   export K8S_AUTH_HOST=https://api.<cluster>:6443
   export K8S_AUTH_API_KEY=<token>
   export K8S_AUTH_SSL_CA_CERT=/path/to/api-ca.crt   # or K8S_AUTH_VERIFY_SSL=false only for a lab
   ```

The auditor role can read rendered MachineConfigs, which contain the cluster
pull secret. If your policy forbids that, delete the `machineconfigs` rule from
`rbac/auditor.yaml` and set `pqc_read_machineconfigs: false`. The kubelet,
FIPS and SSH controls (PQC-SSH-01/02/03) and PQC-OPS-03 then report ERROR
(evidence not collected), and `just access` reports that one permission as
missing.

If your cluster names a ConfigMap in the Image config's
`additionalTrustedCA`, or a proxy CA ConfigMap other than `user-ca-bundle`,
add it to `rbac/auditor.yaml` (the file says where). `just access` does not
check those two reads; without them that CA bundle is reported as ERROR.

## Check access before auditing

```sh
just access          # Ansible: SelfSubjectAccessReview for every required read
just can-i           # same list with plain oc auth can-i
just can-i remediate # writes the report's TLS fixes need (still a read-only check)
```

Each missing permission is printed with the `oc auth can-i` command that checks it.

- `just can-i` and `just doctor` use your `oc` login. With the `K8S_AUTH_*`
  variables above, use `just access`.
- The `remediate` profile is a first look only. ansible-ocp-pqc-remediate
  needs cluster-admin and checks its own, larger list.

## AAP

Use the built-in credential type **OpenShift or Kubernetes API Bearer Token**
with the auditor token. It sets `K8S_AUTH_HOST`, `K8S_AUTH_API_KEY` and the CA.
See [AAP.md](AAP.md).
