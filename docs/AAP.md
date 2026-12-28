# Ansible Automation Platform

> **Run in AAP 2.7 on OpenShift 4.22** (ansible-core 2.16, a container
> group, the stock supported execution environment): the access check, the
> audit, the measured audit, the upload to S3 (NooBaa, MinIO) and the
> download link.
>
> **Not run:** AAP 2.5 and 2.6, AAP on RHEL with podman execution nodes, an
> execution environment built from this repository, surveys, schedules,
> `compare.yml`, the reviewer Role, AWS S3 and Ceph, and the download
> from OpenShift Data Foundation's console page.
> `just fetch-report` was run on macOS and in a RHEL 9 container.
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

A job's files are gone when the job ends. To keep the report, the job
uploads it as one ZIP to an S3 bucket. This is off until you turn it on.
An audit run from a workstation does not need it: the report is already
in `reports/<run>/`.

Any S3 bucket works the same way. Run with NooBaa, installed on its own
and installed by OpenShift Data Foundation 4.22, and with MinIO
(community release 2025-10-15) outside the cluster. Not run with AWS S3
or Ceph.

**The job uploads with the access key and the secret key you give it.**
Whoever holds those two keys can upload to, read and delete from that
bucket. Your AAP login and your OpenShift login play no part in it.

### What you need

Ask whoever runs the S3 service for these:

| | |
|---|---|
| S3 address | `https://...` |
| Bucket name | The bucket must exist |
| Access key | With NooBaa and AWS: 20 characters. With MinIO: the user's name |
| Secret key | With NooBaa and AWS: 40 characters. With MinIO: that user's secret |
| CA certificate | Only when the S3 address has a certificate from a private CA |

Where the S3 service can limit a key, the job needs to list the bucket
and to read and write its objects. It does not need to delete. Run with a
MinIO user limited to `s3:ListBucket` and `s3:GetBucketLocation` on the
bucket, and `s3:GetObject` and `s3:PutObject` on its objects.

### With NooBaa: claim a bucket

A bucket claim creates the bucket and its keys.

1. Apply:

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

   `pqc-audit` is the namespace `rbac/auditor.yaml` created. Do not claim
   the bucket in the AAP namespace: AAP's own service accounts can read
   Secrets there.

2. Show the bucket name:

   ```sh
   oc -n pqc-audit get configmap pqc-reports -o jsonpath='{.data.BUCKET_NAME}{"\n"}'
   ```

3. Show the two keys. The first value is the access key, the second the
   secret key:

   ```sh
   oc -n pqc-audit extract secret/pqc-reports --to=-
   ```

   Clear the terminal when the keys are in AAP (next step).

### Turn the upload on

1. Put the keys in an AAP credential. Credentials → Create, type
   **Amazon Web Services**. "Access Key": the access key. "Secret Key":
   the secret key.

   Do not give a job the keys through its pod specification. AAP stores
   the environment of the job pod in the job record: a Secret passed with
   `envFrom` was readable there, in clear text, by whoever could read the
   job through the API (seen on AAP 2.7). With the credential, the job
   record shows the secret key as asterisks. The access key stays
   readable: it is an account name, not a secret. A pod specification
   that mounts a Secret is refused by AAP.

2. Only when the S3 address has a certificate from a private CA: give the
   job pod that CA. Instance Groups → Create container group, "Customize
   pod spec". Keep the default spec and add to it. This example is for
   NooBaa's address inside the cluster, which has a certificate from the
   cluster's service CA:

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

3. In the audit templates: add the credential from step 1 next to the
   OpenShift one. When you did step 2, select its instance group. Add the
   extra variables:

   ```yaml
   pqc_publish_s3: true
   pqc_publish_s3_bucket: <bucket name>
   pqc_publish_s3_endpoint: <S3 address>
   pqc_publish_s3_ca_file: /etc/pqc-ca/service-ca.crt   # only with step 2
   ```

   For NooBaa in the same cluster the S3 address is
   `https://s3.openshift-storage.svc`.

   For an S3 service with a publicly trusted certificate, skip step 2
   and leave `pqc_publish_s3_ca_file` out. Run that way with MinIO behind
   a reverse proxy, in the default container group.

4. Run the audit. The output ends with `Uploaded: s3://<bucket>/<object>`
   and the SHA-256 of the ZIP.

All settings: [REPORTS.md](REPORTS.md#copy-a-run-to-s3).

### Optional: a download link

Off by default. Turn it on for people who have no S3 client and no keys.
Leave it off when you fetch reports from S3 yourself.

Add to the template's extra variables:

```yaml
pqc_publish_s3_link_hours: 24
```

| Value | Meaning |
|---|---|
| `0` | No link. The default |
| `1` to `168` | The job prints a link that works for that many hours |

The link downloads that one report. It needs no login and no keys:
anyone who has the link has the report until the link expires. Use the
fewest hours that work.

When people reach the S3 service under another address than the job
does, also set that address. With NooBaa in the same cluster it is the
host of the route `s3` in `openshift-storage`:

```yaml
pqc_publish_s3_link_endpoint: https://<address people use>
```

## 8. Get a report

The object is `pqc-reports/<cluster ID>/pqc-report-<run>.zip`. The job
shows its name at the end of the Output tab and under Details →
Artifacts (`pqc_report_uri`).

| Way | For |
|---|---|
| [The download link](#with-the-download-link) | Anyone the link is given to. Needs a browser |
| [The bucket's keys](#with-the-buckets-keys) | People who hold the keys |
| [The OpenShift console](#in-the-openshift-console-storage-administrators) | Storage administrators, with OpenShift Data Foundation |

### With the download link

Needs a browser and an AAP login that may see the job. Run on AAP 2.7
with Chrome. An AAP user with no role on the job template did not see
its jobs.

1. In AAP open the job: Automation Execution → Jobs → the job.
2. Read the job's number in the address bar. With
   `.../jobs/playbook/18/output` it is 18.
3. Open this address, with your AAP address and that number:

   ```
   https://<AAP address>/api/controller/v2/jobs/<number>/
   ```

4. Search the page (Ctrl+F, on macOS Cmd+F) for `pqc_report_url`.
5. Click the long address right after it. It starts with `https://`.
   The browser downloads `pqc-report-<run>.zip`.
6. Unpack the ZIP. Open `report.html` in the folder it makes.

The link is also at the end of the job's Output tab and under Details →
Artifacts, as text. Copy it from there only with care: one character
too many or too few and the storage refuses the link.

Sending the link to someone gives them the report. They open it in a
browser, then do step 6.

### With the bucket's keys

Use any S3 client you know. It needs the S3 address, the bucket name,
the two keys, and the CA certificate when the address has one from a
private CA.

A bucket that was not claimed, such as one on MinIO, has no keys in the
cluster: use the link or an S3 client.

For a bucket that was claimed (NooBaa), one command does it. Run on
macOS and in a RHEL 9 container. It needs a clone of this repository
with `just`, `curl` 7.75 or newer, `unzip`, a cluster login (`oc`), and
the right to read the bucket claim:

```sh
just fetch-report
```

It reads the bucket name and the keys from the claim, downloads the
newest report, checks every file against its checksum, and unpacks it.
The keys are not shown and not saved.

```
6/6 Download and check            ok (8 files match their checksums)

Report:  reports/downloaded/<run>/report.html
ZIP:     reports/downloaded/pqc-report-<run>.zip

Open it:
  open reports/downloaded/<run>/report.html
```

| Command | Does |
|---|---|
| `just fetch-report` | Downloads the newest report |
| `just fetch-report list` | Lists the reports in the bucket |
| `just fetch-report <name>` | Downloads the report with that name |

When it stops, it says what is wrong and what to do. Settings, for a
claim with another name or place and for an S3 address it cannot find:

```sh
PQC_REPORT_NAMESPACE=<namespace> PQC_REPORT_CLAIM=<name> PQC_S3_ADDRESS=<address> just fetch-report
```

### In the OpenShift console (storage administrators)

With OpenShift Data Foundation. Seen on 4.22: the page and its menu. The
download itself was not run.

1. Storage → Object storage → Buckets.
2. Open the bucket, then the folder `pqc-reports/`, then the folder
   named after the cluster ID.
3. In the row of `pqc-report-<run>.zip`, open the menu at the end of the
   row and choose Download.

This page is not a way to give an auditor access. It reads the Secret
`noobaa-admin` in `openshift-storage` with your login and works with
those keys. They reach every bucket, not only the reports. What the page
shows a user who may not read that Secret was not tested.

### Check it

`just fetch-report` has checked the files against `SHA256SUMS.txt` and
prints two hashes. Compare them with the job in AAP, Details →
Artifacts:

| Printed | Must equal the artifact |
|---|---|
| `pqc_report_zip_sha256` | `pqc_report_zip_sha256` |
| `pqc_manifest_sha256` | `pqc_manifest_sha256` |

A difference means the file is not the one the job made. Do not use it.

For a ZIP you got another way:

```sh
sha256sum pqc-report-<run>.zip        # equals pqc_report_zip_sha256 of the job
unzip pqc-report-<run>.zip && cd <run>
sha256sum -c SHA256SUMS.txt           # every file OK
sha256sum SHA256SUMS.txt              # equals pqc_manifest_sha256 of the job
```

On macOS use `shasum -a 256` in place of `sha256sum`.

The files in the report: [REPORTS.md](REPORTS.md).

### Give a reviewer the right to read the keys (manifest checked, access not tested)

For a claimed bucket. This Role reads the one Secret, the bucket name
and the CA, and nothing else in the namespace:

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

## 9. Keep the reports private

The reports name the cluster, its version, its endpoints and every open
finding. Treat them like a vulnerability scan.

| Do | Why |
|---|---|
| Give AAP the keys in an Amazon Web Services credential, never through a pod specification | AAP stores a job pod's environment in the job record. It showed a secret key that the pod specification set. It shows asterisks for the secret key a credential sets |
| Keep the list of people who hold the keys short. For a claimed bucket: claim it outside the AAP namespace and check `oc adm policy who-can get secret pqc-reports -n pqc-audit` | The keys read, write and delete every report |
| In AAP, let only the audit team use the S3 credential and edit or run the audit templates | A playbook that runs with the credential can read the keys |
| Leave `pqc_publish_s3_link_hours` at 0. When a link is needed, use the fewest hours that work | The link needs no login. It is in the job output and the artifacts, for everyone who can read the job, and it works until it expires |
| Use `https://` only. The audit refuses anything else | Keys and reports must not travel in clear text |
| NooBaa: turn plain HTTP off. Installed on its own: `spec.denyHTTP: true` on the `NooBaa` resource. Installed by OpenShift Data Foundation: `spec.multiCloudGateway.denyHTTP: true` on the `StorageCluster` | Without it the `s3` route also answers plain HTTP, for any other client. With it the route stopped answering plain HTTP (both ways run). The in-cluster service still answered on port 80 (looked at on the first only) |
| Name the CA (`pqc_publish_s3_ca_file`). Never turn verification off | Otherwise the keys can go to the wrong server |
| Keep a downloaded report where only you can read it | The copy on your machine is as sensitive as the one in the bucket. `just fetch-report` writes files only you can read |
| Record `pqc_report_zip_sha256` and `pqc_manifest_sha256` from the job in your ticket | They are stored outside the bucket, so a changed ZIP is noticed |
| Use storage that encrypts at rest | The audit does not encrypt the ZIP |
| Rotate the auditor token before it expires | [Step 2](#2-create-the-credential) |

Know this:

- Deleting the ObjectBucketClaim deletes the bucket and every report in
  it.
- Not run: deleting single reports, expiry rules on the bucket,
  replacing the S3 keys.

## 10. Schedule it

Schedule the audit job, for example weekly.

`pqc_fail_on_open: true` makes the job fail while any scored finding is
FAIL, ERROR or MANUAL. Today that is every run: the certificate signature
finding has no fix yet, and the ML-KEM findings of `openshift-apiserver`
and `oauth-apiserver` stay MANUAL (they cannot be measured, and only a
FAIL can be risk-accepted). To be told about a change instead, compare
`pqc_summary` between jobs, or run `compare.yml`.
