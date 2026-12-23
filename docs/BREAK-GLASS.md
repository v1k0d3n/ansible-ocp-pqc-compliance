# Break-glass recovery

Use this when a TLS change made from a report's remediation breaks access to
the cluster. The audit itself changes nothing. If you applied the change with
[ocp-pqc-upgrades](https://github.com/v1k0d3n/ocp-pqc-upgrades), use its
rollback first.

## Before you change anything

1. Run the audit: `just audit`. Keep `reports/<run>/break-glass.txt` outside
   the cluster. It holds the exact commands that restore the APIServer,
   IngressController and KubeletConfig TLS settings as they were at audit time.
2. Take an etcd backup from one control-plane node only, and copy it off
   the node. With
   [ansible-ocp-pqc-remediate](https://github.com/v1k0d3n/ansible-ocp-pqc-remediate)
   (checks first, SHA-256-verified copy, restore steps in its
   docs/ETCD-BACKUP.md):

   ```sh
   just etcd-backup
   ```

   By hand:

   ```sh
   oc debug --as-root node/<control-plane-node>
   chroot /host
   # With a cluster-wide proxy, first export NO_PROXY, HTTP_PROXY and HTTPS_PROXY.
   /usr/local/bin/cluster-backup.sh /home/core/assets/backup
   ```

   The backup contains every cluster secret. Store it securely, never in a repository.

3. Keep the installer's `auth/kubeconfig` (certificate login, no OAuth needed).
4. Confirm SSH or console access to every control-plane node. With
   [ansible-ocp-pqc-remediate](https://github.com/v1k0d3n/ansible-ocp-pqc-remediate):

   ```sh
   just ssh-verify
   ```

   SSH is the failsafe, not the normal way to a node. For everyday work use
   `oc`, for example `oc debug node/<node>`. Red Hat's Support guide says
   "Accessing cluster nodes by using SSH is not recommended", and keeps SSH
   for when the API or the kubelet does not answer (OpenShift Container
   Platform 4.22, Support, Troubleshooting, "Verifying node health":
   [documentation](https://docs.redhat.com/en/documentation/openshift_container_platform/)).

   The audit never logs in to a node. It reads the authorized SSH keys from
   the API (PQC-SSH-02, PQC-SSH-03). `just audit-measure` also reads what
   sshd offers on port 22, without logging in. Neither proves that you hold
   a key the nodes accept: only a login does, and `just ssh-verify` is that
   login.

## Symptom: `oc` cannot reach the API after an APIServer change

1. **Wait 10 minutes.** The API server restarts during the rollout. On a
   single-node cluster it is unavailable for minutes at a time.
2. Try the installer kubeconfig: `oc --kubeconfig <install-dir>/auth/kubeconfig get co`.
   If it works, run section 1 of `break-glass.txt`.
3. If your client cannot do TLS 1.3 (a very old `oc` or `kubectl` build, or
   an OpenSSL-based tool on RHEL 7), use a current `oc`.
4. If nothing outside the cluster reaches the API, run section 2 of
   `break-glass.txt` on a control-plane node (it uses the node's
   `localhost-recovery.kubeconfig`).
5. If `localhost-recovery.kubeconfig` also fails, the kube-apiserver is not
   running on that node. Do not edit static pod manifests. Open a Red Hat
   support case (severity 1 for production) and reference your etcd backup.

## Symptom: a node does not return after a kubelet change

1. `oc get mcp` and `oc get nodes`. The Machine Config Operator updates one
   node at a time and stops at a failed node; the others keep running.
2. Restore or delete the KubeletConfig (section 1 of `break-glass.txt`).
3. If the node stays `NotReady`, open a Red Hat support case.

## Symptom: routes fail after an IngressController change

The API is not affected. Run the IngressController line from section 1 of
`break-glass.txt`.

## After recovery

Run `just audit` and `just compare` to record the state you returned to.
