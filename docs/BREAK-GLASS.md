# Break-glass: the restore point

The audit changes nothing, so it has nothing to recover from. Changes are
made with
[ansible-ocp-pqc-remediate](https://github.com/v1k0d3n/ansible-ocp-pqc-remediate),
and the recovery guide lives there:
[docs/BREAK-GLASS.md](https://github.com/v1k0d3n/ansible-ocp-pqc-remediate/blob/main/docs/BREAK-GLASS.md).

What the audit gives you for a recovery:

## `break-glass.txt`

Every run writes `reports/<run>/break-glass.txt`: the commands that put the
APIServer, IngressController and KubeletConfig TLS settings back as they
were when that audit ran.

1. Run the audit before you change anything: `just audit`.
2. Copy `break-glass.txt` somewhere outside the cluster.
3. A change made with ansible-ocp-pqc-remediate is undone with its rollback
   commands. Use `break-glass.txt` for a change made by hand, or when no
   backup of that change exists.

| Section | Use it when |
|---|---|
| 0 | Before a change: does a control-plane node accept an SSH key at all |
| 1 | The API answers: restore through the API |
| 2 | The API does not answer from outside: restore on a control-plane node |

## Can you get back in

- PQC-OPS-03 in the report: whether the control-plane nodes accept an SSH
  key. With none, SSH break-glass is not possible.
- The audit never logs in to a node. It reads the authorized keys from the
  API (PQC-SSH-02, PQC-SSH-03, PQC-OPS-03). `just audit-measure` also reads
  what sshd offers on port 22, without logging in.
- Neither proves that you hold a key the nodes accept. Only a login does.
  In ansible-ocp-pqc-remediate:

  ```sh
  just ssh-verify
  ```

## Before a change, in ansible-ocp-pqc-remediate

```sh
just etcd-backup      # checks first, copies the backup off the node, verified
just tls-preflight    # which steps can run, and why not
just ssh-verify       # the way back in if the API stops answering
```

Backup and restore:
[docs/ETCD-BACKUP.md](https://github.com/v1k0d3n/ansible-ocp-pqc-remediate/blob/main/docs/ETCD-BACKUP.md).
The TLS steps:
[docs/TLS.md](https://github.com/v1k0d3n/ansible-ocp-pqc-remediate/blob/main/docs/TLS.md).

## After a recovery

```sh
just audit
just compare
```

That records the state you returned to.
