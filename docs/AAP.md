# Ansible Automation Platform

> **Run in AAP 2.7 on OpenShift 4.22** (ansible-core 2.16, a container
> group, the stock supported execution environment): the access check, the
> audit, the measured audit and the upload to S3.
>
> **Not run:** AAP 2.5 and 2.6, AAP on RHEL with podman execution nodes, an
> execution environment built from this repository, surveys, schedules,
> `compare.yml`, and the Amazon Web Services credential for the upload.
> The download commands were run on macOS and with RHEL 9's `curl`.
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

- Automation Execution → Jobs → the job → **Output** ends with the summary
  (status per control, open findings).
- **Details** → Artifacts holds `pqc_run_id`, `pqc_cluster_version`,
  `pqc_summary` and `pqc_manifest_sha256` (the hash of `SHA256SUMS.txt`).
  Workflow templates and the API read the same values.
- Report files are written inside the job container and are lost when the
  job ends. Keep them with the upload to S3 below.
- `compare.yml` needs both runs in the same persistent `pqc_report_dir`.
  Not run in AAP.

## 7. Keep the report: upload to S3

`pqc_publish_s3` uploads each run as one ZIP to a private bucket. All
settings: [REPORTS.md](REPORTS.md#copy-a-run-to-s3).

> **Run:** the upload from an AAP job pod to the in-cluster S3 service,
> with the keys in the pod's environment. That is how the leak below was
> found, and this guide no longer does it. **Not run yet:** the same
> upload with the keys in an AAP credential, as described here.

1. Get a bucket and its keys. Any S3 bucket works. On OpenShift with
   OpenShift Data Foundation or the Multicloud Object Gateway, claim one:

   ```yaml
   apiVersion: objectbucket.io/v1alpha1
   kind: ObjectBucketClaim
   metadata:
     name: pqc-reports
     namespace: pqc-audit
   spec:
     generateBucketName: pqc-reports
     storageClassName: openshift-storage.noobaa.io
   ```

   It creates a Secret and a ConfigMap named `pqc-reports`: the keys, the
   bucket name (`BUCKET_NAME`) and the in-cluster S3 host. `pqc-audit` is
   the namespace `rbac/auditor.yaml` created. Do not claim it in the AAP
   namespace: AAP's own service accounts can read Secrets there.

2. Put the keys in an AAP credential. Credentials → Create, type
   **Amazon Web Services**: "Access Key" and "Secret Key". Read them with:

   ```sh
   oc -n pqc-audit get secret pqc-reports -o jsonpath='{.data.AWS_ACCESS_KEY_ID}' | base64 -d; echo
   oc -n pqc-audit get secret pqc-reports -o jsonpath='{.data.AWS_SECRET_ACCESS_KEY}' | base64 -d; echo
   oc -n pqc-audit get configmap pqc-reports -o jsonpath='{.data.BUCKET_NAME}'; echo
   ```

   Clear the terminal afterwards.

   Do not give a job the keys through its pod specification. AAP stores
   the environment of the job pod in the job record: a Secret passed with
   `envFrom` was readable there, in clear text, by whoever could read the
   job through the API (seen on AAP 2.7). What a credential sets is hidden
   there. A pod specification that mounts a Secret is refused by AAP.

3. The in-cluster S3 service of OpenShift Data Foundation has a
   certificate from the cluster's service CA. Give the job pod that CA:
   Instance Groups → Create container group, "Customize pod spec". Keep
   the default spec and add to it:

   ```yaml
   spec:
     containers:
       - name: worker
         volumeMounts:
           - name: service-ca
             mountPath: /etc/pqc-ca
             readOnly: true
     volumes:
       - name: service-ca
         configMap:
           name: openshift-service-ca.crt
   ```

   For an S3 service with a certificate the execution environment already
   trusts, skip this step and `pqc_publish_s3_ca_file`.

4. In the audit templates: add the credential from step 2 next to the
   OpenShift one, select the instance group from step 3, and add the
   extra variables:

   ```yaml
   pqc_publish_s3: true
   pqc_publish_s3_bucket: <BUCKET_NAME from step 2>
   pqc_publish_s3_endpoint: https://s3.openshift-storage.svc
   pqc_publish_s3_ca_file: /etc/pqc-ca/service-ca.crt
   ```

5. Run the audit. The output ends with the object name and the SHA-256 of
   the ZIP. The job artifacts gain `pqc_report_uri`,
   `pqc_report_zip_sha256`, `pqc_report_url` and `pqc_report_url_expires`.

## 8. Collect a report

### Find it

In the job (Automation Execution → Jobs):

| Where | What |
|---|---|
| Output, task "Show where the ZIP is" | `Uploaded: s3://<bucket>/<object>` and `SHA-256 of the ZIP` |
| Details → Artifacts | `pqc_report_uri`, `pqc_report_zip_sha256`, `pqc_manifest_sha256` |

The object is `pqc-reports/<cluster ID>/pqc-report-<run>.zip`.

### Download it with the keys

For whoever may read the Secret `pqc-reports` of the bucket claim. Needs
`oc`, and `curl` 7.75 or newer (RHEL 9 and macOS have it). Ask the cluster administrator for the
S3 address people use: with the Multicloud Object Gateway it is the host
of the route `s3` in `openshift-storage`.

```sh
umask 077                      # files you create are readable by you only
NS=pqc-audit                  # the namespace of the bucket claim
S3=<S3 host>

B=$(oc -n $NS get configmap pqc-reports -o jsonpath='{.data.BUCKET_NAME}')
AK=$(oc -n $NS get secret pqc-reports -o jsonpath='{.data.AWS_ACCESS_KEY_ID}' | base64 -d)
SK=$(oc -n $NS get secret pqc-reports -o jsonpath='{.data.AWS_SECRET_ACCESS_KEY}' | base64 -d)
oc -n $NS get configmap kube-root-ca.crt -o jsonpath='{.data.ca\.crt}' > ca.crt

# The keys go to curl on standard input, not on its command line.
s3() { printf 'user = "%s:%s"\n' "$AK" "$SK" | curl -sf -K - --cacert ca.crt --aws-sigv4 "aws:amz:us-east-1:s3" "$@"; }

# List the reports
s3 "https://$S3/$B?list-type=2" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g'

# Download one
K=<one line from the list>
s3 -o "$(basename $K)" "https://$S3/$B/$K"

unset AK SK
```

`ca.crt` verifies the route when the cluster's ingress certificate is
signed by the cluster's own CA. With a certificate from another CA, name
that CA's file, or leave `--cacert ca.crt` out when your system trusts it.

Any other S3 client works with the same keys, address and CA.

### Check it

```sh
sha256sum pqc-report-<run>.zip        # equals pqc_report_zip_sha256 of the job
unzip pqc-report-<run>.zip && cd <run>
sha256sum -c SHA256SUMS.txt           # every file OK
sha256sum SHA256SUMS.txt              # equals pqc_manifest_sha256 of the job
```

On macOS use `shasum -a 256` in place of `sha256sum`. A difference means
the file is not the one the job made. Do not use it.

Open `report.html` in a browser. The other files:
[REPORTS.md](REPORTS.md).

### Give a reviewer the right to download (manifest checked, access not tested)

This Role reads the one Secret, the bucket name and the CA, and nothing
else in the namespace:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pqc-report-reader
  namespace: pqc-audit
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["pqc-reports"]
    verbs: ["get"]
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["pqc-reports", "kube-root-ca.crt"]
    verbs: ["get"]
```

```sh
oc -n pqc-audit create rolebinding pqc-report-reader --role=pqc-report-reader --user=<user>
```

The keys can also upload to and delete from the bucket. Give the Role to
people you would trust with that.

### Without the keys: a link that expires

For a reviewer with no access to the cluster. Add to the template's extra
variables:

```yaml
pqc_publish_s3_link_hours: 4
pqc_publish_s3_link_endpoint: https://<S3 host>
```

The job output and the artifact `pqc_report_url` then hold a link that
downloads this one ZIP until `pqc_report_url_expires`:

```sh
curl -f --cacert ca.crt -o pqc-report.zip '<link>'
```

Then [check it](#check-it). Whoever has the link has the report: see
below.

## 9. Keep the reports private

The reports name the cluster, its version, its endpoints and every open
finding. Treat them like a vulnerability scan.

| Do | Why |
|---|---|
| Give AAP the keys in an Amazon Web Services credential, never through a pod specification | AAP stores a job pod's environment in the job record. It showed a key that the pod specification set. It hides what a credential sets (seen for the OpenShift token) |
| Claim the bucket outside the AAP namespace, and keep the list of people who can read its Secret short: `oc adm policy who-can get secret pqc-reports -n pqc-audit` | The keys read, write and delete every report |
| In AAP, let only the audit team use the S3 credential and edit or run the audit templates | A playbook that runs with the credential can read the keys |
| Leave `pqc_publish_s3_link_hours` at 0. When a link is needed, use the fewest hours that work | The link needs no login. It is in the job output and the artifacts, for everyone who can read the job, and it works until it expires |
| Use `https://` only. The audit refuses anything else | Keys and reports must not travel in clear text |
| Multicloud Object Gateway: set `spec.denyHTTP: true` on the `NooBaa` resource | Without it the `s3` route also answers plain HTTP, for any other client. With it the route stopped answering plain HTTP. The in-cluster service still answered on port 80 |
| Name the CA (`pqc_publish_s3_ca_file`, `--cacert`). Never turn verification off | Otherwise the keys can go to the wrong server |
| Download with `umask 077`, check the hashes, `unset` the keys | The copy on your machine is as sensitive as the one in the bucket |
| Record `pqc_report_zip_sha256` and `pqc_manifest_sha256` from the job in your ticket | They are stored outside the bucket, so a changed ZIP is noticed |
| Use storage that encrypts at rest | The audit does not encrypt the ZIP |
| Rotate the auditor token before it expires | [Step 2](#2-create-the-credential) |

Know this:

- Deleting the ObjectBucketClaim deletes the bucket and every report in
  it.
- Not run: `denyHTTP` under a full OpenShift Data Foundation install,
  deleting single reports, expiry rules on the bucket, replacing the S3
  keys.

## 10. Schedule it

Schedule the audit job, for example weekly.

`pqc_fail_on_open: true` makes the job fail while any scored finding is
FAIL, ERROR or MANUAL. Today that is every run: the certificate signature
finding has no fix yet, and the ML-KEM findings of `openshift-apiserver`
and `oauth-apiserver` stay MANUAL (they cannot be measured, and only a
FAIL can be risk-accepted). To be told about a change instead, compare
`pqc_summary` between jobs, or run `compare.yml`.
