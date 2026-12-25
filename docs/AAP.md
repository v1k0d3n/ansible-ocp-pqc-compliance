# Ansible Automation Platform

> **Run in AAP 2.7 on OpenShift 4.22** (ansible-core 2.16, a container
> group, the stock supported execution environment): the access check, the
> audit, the measured audit and the upload to S3.
>
> **Not run:** AAP 2.5 and 2.6, AAP on RHEL with podman execution nodes, an
> execution environment built from this repository, surveys, schedules,
> `compare.yml`, and the Amazon Web Services credential for the upload.
> CI runs the unit tests, the syntax check and `ansible-test sanity` on
> every ansible-core from 2.16 up, not inside an execution environment.

## 1. Execution environment

The supported execution environment (EE) that AAP 2.7 ships
(`ee-supported-rhel9`, "Default execution environment") has what the
playbooks need: the Python `kubernetes` client, `cryptography`, `PyYAML`,
`jsonpatch`, `boto3` and `openssl`. Use it as it is. The project sync adds
`kubernetes.core` from `collections/requirements.yml`.

Build your own only if you cannot use that one. This has not been built or
run:

```sh
.venv/bin/pip install ansible-builder
.venv/bin/ansible-builder build -t <registry>/ocp-pqc-ee:<tag> -f execution-environment.yml
podman push <registry>/ocp-pqc-ee:<tag>
```

The base image comes from `registry.redhat.io` and needs a Red Hat login
(`podman login registry.redhat.io`). `execution-environment.yml` names
minimum versions, not the pinned ones in `requirements.txt`. Two builds
can differ.

## 2. Create the credential

1. Cluster administrator: `oc apply -f rbac/auditor.yaml`
2. Create a token: `oc create token pqc-auditor -n pqc-audit --duration=720h`
   (rotate it before it expires)
3. AAP → Automation Execution → Infrastructure → Credentials → Create,
   type **OpenShift or Kubernetes API Bearer Token**: the API address, the
   token, and the API CA certificate, with "Verify SSL" on.

The CA that signs the API certificate is in the ConfigMap `kube-root-ca.crt`
of any namespace:

```sh
oc get configmap kube-root-ca.crt -n default -o jsonpath='{.data.ca\.crt}'
```

To replace the token later: edit the credential, click the reset button
next to the token field (it is locked until you do), paste, save.

When the token is rejected or has expired, the access check and the audit
stop with "You are not logged in to the cluster, or the login has expired
(401 Unauthorized)."

## 3. Create the project

Projects → Create: source control type Git, the URL of this repository,
and a release tag (for example `v0.4.0`) as the branch/tag/commit.
AAP installs `collections/requirements.yml` on sync. The `v1k0d3n.ocp_pqc`
collection is in the repository next to the playbooks and needs no install.

## 4. Create the inventory

1. Inventories → Create inventory.
2. In it: Sources → Create source, "Sourced from a Project", the project
   from step 3.
3. Inventory file: type `inventory/localhost.yml`. It is not in the list
   (AAP lists it under playbooks). Save, then sync the source.

The inventory then has one host, `localhost`, with
`ansible_connection: local`. A `localhost` host you add by hand without
that is reached over SSH, and the job fails.

## 5. Create job templates

| Template | Playbook | Notes |
|---|---|---|
| PQC access check | `access_check.yml` | Run first. Fails when a permission is missing |
| PQC audit | `audit.yml` | Read-only |
| PQC audit, measured | `audit.yml` | Extra variable `pqc_measure: true`. The job must reach the nodes: [MEASURE.md](MEASURE.md) |

Settings for all three:

- The inventory from step 4, the EE from step 1, the credential from step 2.
- Extra variables override `config/settings.yml`. `pqc_frameworks` and
  `pqc_profiles` are lists: pass them as YAML extra variables or a
  multiple-choice (multiple select) survey question, never as text.
  `pqc_require_fips` is a boolean.
- Risk acceptances: `config/exceptions.yml` is git-ignored, so a project
  sync does not bring it. Put the file where the job can read it and set
  `pqc_exceptions_file`.

On the test cluster the three jobs took 37, 80 and 107 seconds. A job pod
of the default container group reached every endpoint the measurement
reads (node ports 22, 2379, 6443, 10250, 10257, 10259, and the router).

## 6. Results in AAP

- The job output ends with the summary (status per control, open findings).
- `set_stats` publishes `pqc_run_id`, `pqc_cluster_version`, `pqc_summary`
  and `pqc_manifest_sha256` (the hash of `SHA256SUMS.txt`) as job artifacts,
  available to workflow templates and the API.
- Report files are written inside the job container and are lost when the
  job ends. Keep them with the upload to S3 below.
- `compare.yml` needs both runs in the same persistent `pqc_report_dir`.
  Not run in AAP.

## 7. Keep the report: upload to S3

`pqc_publish_s3` uploads each run as one ZIP. All settings:
[REPORTS.md](REPORTS.md#copy-a-run-to-s3). The job needs the S3 keys in its
environment.

### AAP on OpenShift, bucket from an ObjectBucketClaim (run)

The job pod takes the keys straight from the claim. Nobody copies them
into AAP.

1. Claim a bucket in the namespace the job pods run in. This needs an S3
   bucket provisioner on the cluster (OpenShift Data Foundation or the
   Multicloud Object Gateway).

   ```yaml
   apiVersion: objectbucket.io/v1alpha1
   kind: ObjectBucketClaim
   metadata:
     name: pqc-reports
     namespace: <AAP namespace>
   spec:
     generateBucketName: pqc-reports
     storageClassName: openshift-storage.noobaa.io
   ```

   It creates a Secret and a ConfigMap named `pqc-reports`: the keys, the
   bucket name (`BUCKET_NAME`) and the in-cluster S3 host.

2. Instance Groups → Create container group, "Customize pod spec". Keep
   the default spec and add to it:

   ```yaml
   spec:
     containers:
       - name: worker
         envFrom:
           - secretRef:
               name: pqc-reports
           - configMapRef:
               name: pqc-reports
         volumeMounts:
           - name: service-ca
             mountPath: /etc/pqc-ca
             readOnly: true
     volumes:
       - name: service-ca
         configMap:
           name: openshift-service-ca.crt
   ```

3. In the audit templates: select that instance group, and add the extra
   variables:

   ```yaml
   pqc_publish_s3: true
   pqc_publish_s3_endpoint: https://s3.openshift-storage.svc
   pqc_publish_s3_ca_file: /etc/pqc-ca/service-ca.crt
   ```

   The bucket name comes from `BUCKET_NAME`.

4. Run the audit. The output ends with the object name and the SHA-256 of
   the ZIP. The job artifacts gain `pqc_report_uri`,
   `pqc_report_zip_sha256`, `pqc_report_url` and `pqc_report_url_expires`.

Who can read the reports: whoever can read the Secret `pqc-reports` in
that namespace, and whoever can run a job in that container group. Keep
both lists short.

### Any AAP, keys in an AAP credential (not run)

Attach an **Amazon Web Services** credential holding the bucket's access
key and secret key to the audit templates, and set `pqc_publish_s3`,
`pqc_publish_s3_bucket` and `pqc_publish_s3_endpoint` as extra variables.

### Download and check a report

With any S3 client and the keys, download the ZIP. Then:

```sh
sha256sum pqc-report-<run>.zip        # equals pqc_report_zip_sha256 of the job
unzip pqc-report-<run>.zip && cd <run>
sha256sum -c SHA256SUMS.txt           # every file OK
sha256sum SHA256SUMS.txt              # equals pqc_manifest_sha256 of the job
```

On macOS use `shasum -a 256` in place of `sha256sum`.

## 8. Schedule it

Schedule the audit job, for example weekly.

`pqc_fail_on_open: true` makes the job fail while any scored finding is
FAIL, ERROR or MANUAL. Today that is every run: the certificate signature
finding has no fix yet, and the ML-KEM findings of `openshift-apiserver`
and `oauth-apiserver` stay MANUAL (they cannot be measured, and only a
FAIL can be risk-accepted). To be told about a change instead, compare
`pqc_summary` between jobs, or run `compare.yml`.
