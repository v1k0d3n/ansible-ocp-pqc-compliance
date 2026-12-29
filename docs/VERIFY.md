# Verify a handshake by hand

PQC-KEX-01 is MANUAL when the configuration is right (TLS 1.3 only) but no
handshake on your cluster has shown that the endpoint accepts ML-KEM. `just audit-measure`
([MEASURE.md](MEASURE.md)) does this for every endpoint it can reach. Use the
steps below for the rest (`openshift-apiserver`, `oauth-apiserver`), or to
double-check a result. Record the result with the finding.

These checks need OpenSSL 3.5 or newer. Run them from a node and check first
with `openssl version` (a 4.22.25 node had OpenSSL 3.5.8, a 5.0.6 node
3.5.9).

This needs cluster-admin, not the read-only auditor identity. Step 1
creates a temporary debug pod on the node: the only step in this project's
docs that is not read-only. The pod is removed when you leave the shell.

## 1. Open a shell on a node

```sh
oc debug node/<node>
chroot /host
```

## 2. Check each surface

Replace `<host>:<port>`:

| Surface | Target |
|---|---|
| API server | `localhost:6443` (from a control-plane node) |
| etcd | `<control-plane-node-ip>:2379` |
| Kubelet | `<node-ip>:10250` |
| Ingress | `<router-host>:443` (a route the router terminates: edge or reencrypt, not passthrough) |
| openshift-apiserver | `<cluster-ip>:443`, from `oc get svc api -n openshift-apiserver -o jsonpath='{.spec.clusterIP}'` |
| oauth-apiserver | `<cluster-ip>:443`, from `oc get svc api -n openshift-oauth-apiserver -o jsonpath='{.spec.clusterIP}'` |

The last two rows have not been run by this project yet.

```sh
# Must fail: TLS 1.2 refused
openssl s_client -connect <host>:<port> -tls1_2 </dev/null 2>&1 | grep -E 'alert|Protocol'

# Must succeed with the ML-KEM hybrid group
openssl s_client -connect <host>:<port> -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep 'Negotiated TLS1.3 group'
```

Expected: the first prints an alert (`alert number 70`, protocol version);
the second prints `Negotiated TLS1.3 group: X25519MLKEM768`.

The next paragraph is from Red Hat's statements, cited under PQC-FIPS-01
in [CONTROLS.md](CONTROLS.md). This project has not tested a FIPS cluster.

On FIPS clusters, expect no ML-KEM group on the control plane: Red Hat states
its ML-KEM key exchange has no FIPS-mode support, and in Red Hat's FIPS build
of Go (golang-fips) FIPS mode limits TLS groups to P-256, P-384 and P-521.
The router (HAProxy, OpenSSL) differs: on 5.0 in FIPS mode it drops only
X25519 and X25519MLKEM768, so a Custom groups list with SecP256r1MLKEM768 or
SecP384r1MLKEM1024 may still be offered at ingress. Test what the endpoint
actually negotiates:

```sh
for g in SecP256r1MLKEM768 SecP384r1MLKEM1024 X25519MLKEM768; do
  echo "== $g"; openssl s_client -connect <host>:<port> -tls1_3 -groups $g </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|alert'
done
```

A handshake failure for every group means the endpoint offers classical key
exchange only. Record the result with the finding (PQC-KEX-01 is MANUAL on
FIPS clusters).
