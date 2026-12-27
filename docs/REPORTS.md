# Reading the reports

## Statuses

| Status | Meaning | Counts as open |
|---|---|---|
| FAIL | Evidence shows the control is not met | yes |
| ERROR | Evidence could not be read. Treated as not met: fix access, then re-run | yes |
| MANUAL | Configuration looks right but needs a measurement or review (`just audit-measure`, [MEASURE.md](MEASURE.md), or by hand: [VERIFY.md](VERIFY.md)) | yes |
| RISK_ACCEPTED | Not met, covered by an approved, unexpired risk acceptance | no |
| PASS | Evidence shows the control is met | no |
| NOT_APPLICABLE | Does not apply to this OpenShift version or the selected frameworks | no |

A control's status, first match wins:

| Control status | When |
|---|---|
| OPEN | Any finding is FAIL or ERROR |
| NEEDS_REVIEW | Any finding is MANUAL |
| NOT_APPLICABLE | Every finding is NOT_APPLICABLE |
| RISK_ACCEPTED | Any finding is RISK_ACCEPTED |
| SATISFIED | Every finding passes or is not applicable |

Readiness checks (cluster operators settled, pool labels, an SSH key on the
control-plane nodes) are shown but not scored.

report.html and report.md give every control its own section, in control
order, whatever its status: what is checked, why, every finding, the fix and
the references. Passing controls show the fix as "no action needed now".

## Evidence

Each finding names its evidence basis:

| Basis | Source |
|---|---|
| operator observedConfig | The TLS settings each control-plane operator renders for its component |
| IngressController status.tlsProfile | The profile the ingress operator applied to the router |
| rendered MachineConfig | `kubelet.conf` and FIPS mode in the configuration a pool runs |
| resolved from spec | Profile inheritance, used only when the operator publishes no status |

A finding that used the opt-in measurement says so: `measured:` in
Observed or in its evidence, or the note "Confirmed by handshake." when the
measurement agrees with the configuration.

`evidence.json` holds the extracted values for every finding.

## Risk acceptance

1. Copy `config/exceptions.example.yml` to `config/exceptions.yml`.
2. Add one entry per accepted finding: control, subject, reason, approver,
   expiry date. Every field is checked; an invalid entry stops the audit.
3. Re-run the audit. Matching FAIL findings show as RISK_ACCEPTED until the
   expiry date, then FAIL again with the expiry noted. ERROR findings are never
   accepted.

## POA&M

`poam.csv` has one row per open scored finding with the weakness, impact,
NIST SP 800-53 controls, severity, remediation plan, vendor dependency and
the deadlines that apply. Fill in point of contact, milestones and scheduled
completion. Rows keep the same `poam_id` (the finding id) across runs.

## CBOM

`cbom.json` is a cryptography bill of materials in CycloneDX 1.7 JSON. Load
it into any tool that reads CycloneDX, or keep it as your cryptographic
inventory.

What it lists:

| Item | CycloneDX type | Where it comes from |
|---|---|---|
| Each TLS endpoint (API servers, etcd, ingress, kubelet), sshd per pool, image signature policies | `services[]` | Operator status, rendered MachineConfigs, image policies |
| TLS versions and cipher suites each endpoint allows | `protocol` components | Same |
| Algorithms (AES, ECDHE, RSA, ML-KEM...) | `algorithm` components | Derived from the suites, groups, certificates and keys |
| CA certificates in the platform, proxy and registry bundles | `certificate` components | The ConfigMaps the audit reads |
| SSH authorized keys and image-signing keys | `related-crypto-material` (public keys) | Rendered MachineConfigs, ClusterImagePolicy, ImagePolicy |

Every endpoint has `ocp-pqc:purpose` and `ocp-pqc:where-used` properties.

How to read it:

- By default it is built from cluster configuration, not a network scan. A
  component that uses its built-in TLS groups has no `tlsGroups`, and its
  service says so in `ocp-pqc:tls-groups`.
- After `just audit-measure`, a measured endpoint lists the groups it
  accepted per TLS version, and `ocp-pqc:measured` says when and from where.
  A failed measurement is in `ocp-pqc:measurement-failed`.
- `ocp-pqc:mlkem-reference-test` records what the project's own handshake
  test found on that OpenShift release. It is not a measurement of your
  cluster. With FIPS mode on or unknown it says "not assumed". It is left
  out when the endpoint was measured.
- An endpoint the audit could not read has no protocol and an
  `ocp-pqc:not-assessed` property with the reason.
- It contains public material only. No private keys, key bytes, SSH key
  comments or registry names.
- The same evidence always gives the same file, so two runs can be diffed.

Check it against the official CycloneDX 1.7 schema, offline. The validator
is a developer tool: run `just setup-dev` once first.

```sh
just validate-cbom            # newest run
just validate-cbom <run>
```

## Checksums (integrity)

Every run folder has `SHA256SUMS.txt`: the SHA-256 of each file the audit
wrote (reports, findings, evidence, POA&M, break-glass, CBOM). `just compare` adds
`SHA256SUMS-changes-since-<run>.txt` for the change report.

1. Record the manifest's own hash outside the folder. The audit prints it
   (`SHA-256 of SHA256SUMS.txt: ...`). In AAP the playbook also sets it as
   the job's `pqc_manifest_sha256` artifact. Put it in your ticket or audit record.
2. Verify later:

   ```sh
   just verify-report <run>                         # or, in the run folder:
   sha256sum -c SHA256SUMS.txt                      # Linux
   shasum -a 256 -c SHA256SUMS.txt                  # macOS
   ```

3. Check that `sha256sum SHA256SUMS.txt` still matches the hash you recorded.

A manifest stored next to the files only detects changes by someone who did
not also rewrite the manifest. Step 1 closes that gap; for stronger proof,
sign `SHA256SUMS.txt` (for example with GPG or Sigstore) under your own
process.

`just compare` refuses to compare a run whose `findings.json` no longer
matches its manifest, and warns for runs made before manifests existed.

## Copy a run to S3

Off by default. A run from a workstation does not need it: the report is
already in `reports/<run>/`. Use it where the run folder does not outlive
the job (AAP), or to keep evidence in one place.

When on, the audit packs the run into one ZIP and uploads it to a bucket.
It can also print a download link that expires. The link is a second
setting, off by default.

> **Run with two S3 services.**
>
> - NooBaa, installed on its own and installed by OpenShift Data
>   Foundation 4.22.
> - MinIO, community release 2025-10-15, outside the cluster: reached
>   directly (certificate from a private CA) and through a reverse proxy
>   (publicly trusted certificate, no CA file).
>
> With each: the upload and the download link, from a workstation and
> from an AAP 2.7 job (MinIO from AAP: through the reverse proxy). From
> the workstation also the refusals: no keys, wrong key, wrong or missing
> CA, existing object, missing bucket.
>
> **Not run:** AWS S3, Ceph.

It uses standard S3 calls, so it is built for any S3 service. Only NooBaa
and MinIO have been run. Nothing on the audited cluster is touched.

The S3 service must answer on `https://` with a certificate the job can
verify. When you set `pqc_publish_s3_endpoint`, it must accept path-style
addresses (`https://<address>/<bucket>/<object>`).

The job uploads with the access key and the secret key you give it.
Whoever holds those two keys can upload to, read and delete from that
bucket.

1. Give the job the S3 keys in its environment: `AWS_ACCESS_KEY_ID` and
   `AWS_SECRET_ACCESS_KEY`. There is no setting for them, so they cannot
   end up in a variable file or in the job output.
   In AAP use an Amazon Web Services credential, not the pod
   specification: AAP stores a job pod's environment in the job record.
   Steps: [AAP.md](AAP.md#7-keep-the-report-upload-to-s3).
2. Set in [config/settings.yml](../config/settings.yml), or as extra
   variables:

   | Setting | Default | Meaning |
   |---|---|---|
   | `pqc_publish_s3` | `false` | Upload each run |
   | `pqc_publish_s3_bucket` | `BUCKET_NAME` from the environment | The bucket. It must exist |
   | `pqc_publish_s3_endpoint` | empty (AWS) | Address of the S3 service, `https://...` |
   | `pqc_publish_s3_region` | `us-east-1` | Region used to sign requests |
   | `pqc_publish_s3_prefix` | `pqc-reports` | First part of the object name |
   | `pqc_publish_s3_ca_file` | empty (system trust store) | CA bundle for the S3 service |
   | `pqc_publish_s3_link_hours` | `0` (no link) | `1` to `168`: print a download link that works for that many hours |
   | `pqc_publish_s3_link_endpoint` | the endpoint | Address people use, when it differs from the one the job uses |

3. Run the audit. The output ends with where the ZIP is and its SHA-256.

What to know:

- The object is `<prefix>/<cluster ID>/pqc-report-<run>.zip`. It holds the
  report files and `SHA256SUMS.txt` in a folder named after the run.
- An object is never replaced. If the name exists, the upload fails.
- "The S3 service refused the keys or the action (403)" can also mean a
  wrong bucket name. A key limited to one bucket gets 403 for every other
  name, whether that bucket exists or not (seen with MinIO).
- Behind a reverse proxy: point it at the service's S3 port, with no
  login page in front. With MinIO that is not the console port: a signed
  request to the console got HTTP 400. Requests are signed, host name
  included, so the proxy must pass them on unchanged.
- The server certificate is always verified. There is no switch to turn
  that off: name the CA in `pqc_publish_s3_ca_file`.
- The upload happens before `pqc_fail_on_open` can fail the job, so a run
  with open findings is still kept.
- The link is a presigned URL. Anyone who has it can download the ZIP
  until it expires. It appears in the job output: leave
  `pqc_publish_s3_link_hours` at 0 where that output is widely readable.
- To get a report back and check it, and to keep the reports private:
  [AAP.md](AAP.md#8-get-a-report).
- To check a download: unzip it, then follow [Checksums](#checksums-integrity).
  The hash of `SHA256SUMS.txt` is in the job output and, in AAP, in the
  job's artifacts, so it is recorded outside the bucket.
- In AAP the job also publishes `pqc_report_uri`, `pqc_report_zip_sha256`,
  `pqc_report_url` and `pqc_report_url_expires` as artifacts.
- The reports name the cluster, its version and its configuration. Keep
  the bucket private.

## Comparing runs

```sh
just compare                                       # two newest runs
just compare -e pqc_compare_before=<run> -e pqc_compare_after=<run>
```

Writes `changes-since-<run>.md` and `.json` into the newer run:

| Group | Means |
|---|---|
| Resolved | Was open, now PASS |
| Accepted | Was open, now RISK_ACCEPTED |
| Regressed | Was closed, now open |
| New | Open, and not in the older run |
| Still open | Open in both, also when the status changed (for example FAIL to ERROR) |
| Changed | Closed in both, with a different status (for example PASS to NOT_APPLICABLE) |
| No longer assessed | Lost coverage: not assessed now, or missing from the newer run |

Use it as the record that a fix worked. Only PASS counts as resolved.
Runs from different clusters are refused unless you set
`pqc_compare_allow_other_cluster=true`.
