# Changelog

## Unreleased

- Tested live on OpenShift 5.0 (5.0.6, multi-node, RHEL CoreOS 9.8 nodes,
  FIPS off): audit, measured audit and a measured CNSA 2.0 audit. Results:
  docs/DEVELOPMENT.md.
- PQC-KEX-02: the finding said a surface "also accepts" the groups its TLS
  profile lists. That list is configuration, not an observation, so it now
  reads "profile also lists". Measured groups are reported separately, as
  before. No result changes.
- PQC-KEX-01 without the measurement, on OpenShift 5.0: the note now says
  the project's reference handshake test saw the component accept
  X25519MLKEM768 on 5.0, as it already does on 4.22. Still MANUAL. The
  CBOM property `ocp-pqc:mlkem-reference-test` is set the same way.

## 0.4.0

First runs in Ansible Automation Platform (AAP 2.7 on OpenShift 4.22,
ansible-core 2.16), which found two bugs.

- Fixed: with `pqc_measure` on ansible-core older than 2.19, the audit
  finished and reported every endpoint as "NOT MEASURED (no result)". The
  measurement had run; ansible-core renamed the module's `results` return
  key and the role read nothing. The key is now `measured`, and the audit
  stops if a measurement that ran returns nothing. Releases up to 0.3.1 are
  affected on AAP and on any ansible-core from 2.16 to 2.18. No measured
  result was ever reported wrongly: the findings stayed MANUAL.
- Fixed: when the cluster rejects the login and the `kubernetes.core`
  module crashes instead of failing cleanly, the access check now names the
  cause ("You are not logged in to the cluster, or the login has expired
  (401 Unauthorized).") instead of "MODULE FAILURE See stdout/stderr". An
  expired AAP token looked like that.
- New: `pqc_publish_s3` copies each run to an S3 bucket as one ZIP, for
  jobs whose run folder does not outlive them (AAP). Off by default. Any S3
  service: AWS, Ceph, NooBaa / OpenShift Data Foundation. Keys come from
  the environment only, the certificate is always verified, an object is
  never replaced, and a download link that expires is optional. See
  [docs/REPORTS.md](../../../../docs/REPORTS.md#copy-a-run-to-s3). New
  module `pqc_publish` (Apache-2.0), new dependency `boto3`, used only
  when publishing is on.
- AAP stores the environment of a job pod in the job record, in clear
  text. Do not hand S3 keys to a job through its pod specification: use
  an AAP credential, whose values AAP hides there.
  [docs/AAP.md](../../../../docs/AAP.md#9-keep-the-reports-private)
- docs/AAP.md rewritten from the runs: what was run and what was not, how
  to download and check a report, how to keep the reports private.

## 0.3.1

Documentation corrected after a line-by-line review against the code. No
change to what the audit reads or how it judges.

- New: [docs/GUIDE.md](../../../../docs/GUIDE.md): who the project is for,
  who does what between the audit and ansible-ocp-pqc-remediate, what to
  expect, what it does not do.
- README: no longer says the audit "works on OpenShift 4.x and 5.x … or
  from Ansible Automation Platform". It is tested on 4.22; 5.x and AAP
  have not been run. Hosted control planes are not supported.
- docs/AAP.md: the inventory to use, list-type survey variables, where
  risk acceptances and reports go, and that `pqc_fail_on_open` fails every
  run today.
- `just validate-cbom` needs `just setup-dev`: now said where the command
  is named.
- docs/REPORTS.md: the compare groups "New", "Still open" and "Changed"
  described as the code sorts them.
- docs/VERIFY.md: needs cluster-admin and creates a debug pod; targets for
  openshift-apiserver and oauth-apiserver.
- Licence: unchanged, now stated and shipped in full. Everything is
  Apache-2.0 except three files of the measurement, which are
  GPL-3.0-or-later. README and galaxy.yml name them, the GPL text is
  added as `COPYING`, and both licence texts are now inside the
  collection file.
- Catalog 2026.12.5: the rollback text of the API server TLS control named
  a recovery guide that moved to ansible-ocp-pqc-remediate.
- CI: one result, `ci-passed`, for branch protection.

## 0.3.0

Fixes now point at ansible-ocp-pqc-remediate, and the audit says whether a
break-glass login is possible at all. Scores are unchanged: the new control
is not scored.

- New control PQC-OPS-03 (Readiness, not scored): the control-plane nodes
  accept at least one SSH key. FAIL means SSH break-glass is not possible.
  Read from the API; the audit still never logs in to a node.
- "How to fix" for the TLS findings names the step and command of
  ansible-ocp-pqc-remediate, for example
  `ansible-ocp-pqc-remediate Step 4: just tls-api-apply`. The shell project
  it replaced is no longer named. Catalog 2026.12.4.
- `break-glass.txt`: a new section 0 lists the SSH keys the control-plane
  nodes accept (type and fingerprint), or says there are none. Restore
  commands for a profile that had a value are printed as compact JSON, the
  same text ansible-ocp-pqc-remediate prints. Their effect is unchanged.
- An expired or missing cluster login is now one sentence with the command
  to log in, not the raw API error.
- `docs/BREAK-GLASS.md` now explains `break-glass.txt` only. The recovery
  guide is the one in ansible-ocp-pqc-remediate.
- `just workflow` and `w` in the menu show the typical order of work,
  including where the fixes are made. The menu follows that order.
- `companion.yml` records what this project and ansible-ocp-pqc-remediate
  must keep the same: shared `just` recipes, the four step names, the
  restore commands, what is said when the cluster login cannot be used, and
  the commands, docs and controls each names from the other. Unit tests hold this project to it. `just companion` (part of
  `just check`, required in CI) compares the two projects.

## 0.2.3

Vendor CBOM scoring fixes from a second outside review. Cluster audit
results are unchanged; vendor CBOM scores can change.

- A component without a `bom-ref` is judged. It was silently left out, so a
  CBOM could score "allowed" while an unapproved algorithm went unread.
- ML-KEM, ML-DSA and SLH-DSA are approved only with a parameter set FIPS
  203, 204 or 205 defines, read from the name or `parameterSetIdentifier`.
  `ML-KEM-999`, `ML-KEM-unknown`, `ML-KEM-768-ipd` and conflicting sets were
  "allowed"; they now need evidence, with the reason in the note. A hybrid
  with such a part needs evidence too. LMS and XMSS sets are not checked.
- PQC-KEX-01 and PQC-FIPS-01 text: with FIPS mode on, only an unmeasured
  endpoint is always MANUAL; a measured one is judged by what it accepted.
  This is what the code already did. Catalog 2026.12.3.

## 0.2.2

Setup fix. Audit results are unchanged.

- `just setup` (without `--dev`) exited with status 1 after installing
  everything, so it never printed `Ready.`. It now finishes. CI runs it on
  RHEL 9 and macOS, twice, so this cannot come back unnoticed.
- Moving from `setup.sh --dev` back to `setup.sh` clears the developer marker,
  so `just doctor` no longer reports changed requirements afterwards.
- Setup and doctor compute the dependency checksum the same way, in Python.
  Existing `.venv` checksums stay valid.

## 0.2.1

Accuracy fixes from an outside review. Results change: read this before
comparing with an older report.

- PQC-KEX-01 never passes from configuration. Without `just audit-measure`
  a TLS 1.3-only endpoint is MANUAL, even where the project's own reference
  handshake saw ML-KEM on the same release (was: PASS). A failed measurement,
  or an older TLS version neither accepted nor refused, is also MANUAL.
- PQC-KEX-01 is renamed "Endpoint accepts ML-KEM hybrid key exchange, TLS 1.3
  only" (was: "...is in effect"). A PASS means the endpoint accepts ML-KEM,
  not that every connection uses it.
- Profiles allow only the post-quantum algorithms each source approves, matched
  by the new `pq_family` fact. Before, anything post-quantum was allowed.
  - Key establishment, NIST IR 8547, US federal and EU: ML-KEM only.
  - HQC, FrodoKEM, Classic McEliece and hybrids built on them: "needs evidence".
  - Signatures: NIST and the EU allow ML-DSA, SLH-DSA, LMS/HSS and XMSS.
    US federal allows ML-DSA and SLH-DSA (the two M-26-15 names); LMS and
    XMSS need review.
  - BSI is unchanged.
- The EU profiles cite the roadmap FAQ (15.04.2026) as a second source.

- Rego policy: with no `on` parameter it judges as of the CBOM's own
  timestamp, like the audit and `score_cbom.yml` (was: today).
- Docs checked against the code: new `docs/COVERAGE.md`; shorter README;
  corrected the effect of `pqc_read_machineconfigs: false` (SSH checks too),
  the control status and compare groups, the measurement effects, KMS for
  etcd encryption, and the CNSA 2.0 wording. The menu adds the measured
  audit, CBOM validation, checksum check and `tools`.

## 0.2.0

- Rego policy for OPA (`policy/`, see docs/POLICY.md): judges
  any CycloneDX CBOM against the same dated profiles as the audit, with
  `summary`, `deny` and `warn` for pipelines. Tests compare it with the
  Python engine on every test CBOM, profile and deadline date.
- `tools.yml` (`just tools`, also run by `just setup-dev`) installs pinned
  OPA into `.venv/bin` after checking its SHA-256. `just doctor` reports it.
- PCI DSS 12.3.3 rows: one row per result listing its services, instead of
  one row per service with the service named twice.
- Profiles judge a cipher suite or group once per TLS version it is used in,
  and judge public keys listed without a service or certificate. Grouped
  rows give `uses` next to `count` (subjects). Results no longer depend on
  the order of the CBOM.

- Opt-in handshake measurement: `just audit-measure` (`pqc_measure: true`).
  The controller reads what each endpoint accepts: no login and no completed
  handshake.
  - TLS: versions, plus TLS 1.3 and 1.2 key exchange groups.
  - sshd: key exchange and host key algorithms.

  Measured results decide PQC-KEX-01/02, the TLS version controls and
  PQC-SSH-01/02/03. A measured old TLS version fails a control whatever the
  configuration says. A measurement never turns a FAIL or ERROR into a
  PASS, and an unclear probe counts as neither accepted nor refused. The
  CBOM lists the measured groups, so profiles judge them. Addresses are
  never written to reports. New module: `pqc_measure` (standard library
  only). New read, used only by the measurement: the cluster Ingress config
  (OAuth host name).
- Dated framework profiles judge the CBOM against NIST IR 8547, OMB M-26-15 /
  EO 14412, BSI TR-02102 (2026-01), the EU PQC roadmap (high- and
  medium-risk) and PCI DSS 12.3.3 (inventory only). Each result shows the
  verdict on the assessment date, the next change and the source section.
  Missing evidence is never counted as allowed. Choose with `pqc_profiles`.
  CNSA 2.0 has no profile: its NSA sources could not be checked.
- `score_cbom.yml` (`just score-cbom <file>`) judges any CycloneDX 1.6/1.7
  CBOM against the same profiles, with no cluster access.
- New report: `cbom.json`, a CycloneDX 1.7 cryptography bill of materials
  (TLS endpoints, protocols, cipher suites, algorithms, CA certificates,
  SSH and image-signing public keys, with purpose and where used). Built
  from the same read-only evidence; no new cluster reads. Checked against
  the official schema in CI and with `just validate-cbom`.
- New controls (read-only, from the API):
  - PQC-SSH-01: SSH key exchange offers ML-KEM (MANUAL until measured).
  - PQC-SSH-02: SSH keys meet classical minimum strength (authorized keys
    from rendered MachineConfigs; host keys when measured).
  - PQC-SSH-03: SSH keys use post-quantum signatures (vendor dependency).
  - PQC-NET-01: OVN IPsec mode (not applicable on a single node).
  - PQC-SIG-01: image signature trust roots (ClusterImagePolicy, ImagePolicy).
- The proxy trusted CA and registry CA ConfigMaps named in the cluster
  configuration are now assessed with the platform CA bundles.
- New reads need new permissions: rbac/auditor.yaml and the access check
  are updated. SSH key comments are never read into reports.
- Reports: every control gets a detail section, passing ones included, so
  each control ID in the summary table links to its section (11 of 14 links
  were dead before). The separate "Checks passed" and "Not applicable"
  tables are gone: those findings appear under their control. The render
  test fails on any in-page link without a target.
- README screenshots are captured directly by Chrome (sips ignored the crop
  offset, so the summary image showed the wrong part of the page).
- Second independent review fixes:
  - PQC-KEX-01 passes only on surfaces a handshake measured (platform.yml
    mlkem_verified), and only when the groups include X25519MLKEM768.
  - A control-plane rollout (Progressing condition, node behind the latest
    revision), a cluster update in progress, an unreadable node list or
    missing pool machine counts make a PASS MANUAL.
  - Feature gates come from the block for the running version only.
  - RSASSA-PSS with SHA-1 and unrecognized key types no longer pass PQC-PKI-02.
  - Static (EC)DH, PSK, SRP and anonymous cipher suites are flagged.
  - The same ConfigMap listed twice gets distinct subjects; duplicate
    finding ids stop the run instead of hiding results.
  - compare orders runs by collection time, refuses a reversed pair and
    runs from different clusters, and writes into the folder it read.
  - pqc_assess_at cannot be earlier than the evidence and is shown in
    every report.
  - Ingress inferred from an Old profile is TLS 1.1 (the operator converts
    1.0); the sample report now shows that.
  - Control text: SP 800-52r2 allows TLS 1.3-only servers; CNSA 2.0 profile
    needs pure ML-KEM-1024, which OpenShift does not offer; CFG-01 and
    FIPS-01 attributions corrected.
- Every run writes SHA256SUMS.txt (sha256sum format) for the files it
  created and prints the manifest's own hash. compare writes one for the
  change report and refuses runs whose findings.json no longer matches.
  New recipe: just verify-report.
- No PASS without evidence. Failed reads (such as 403), empty lists,
  unparseable certificate bundles, ingress status not yet published, pools
  mid-update and unsupportedConfigOverrides now give ERROR or MANUAL instead
  of PASS. A MachineConfig without spec.fips counts as FIPS unknown.
- PQC-KEX-02 (CNSA 2.0) is never PASS. It fails below TLS 1.3, when other
  groups are also accepted, or without the TLSGroupPreferences gate.
- PQC-DAR-01 needs EncryptionCompleted on all three API servers.
- OpenShift 5.x default profile corrected to Intermediate. ML-KEM marked
  verified for 4.22 only; 5.x results are MANUAL until verified by handshake.
- compare: risk-accepted and no-longer-assessed findings are no longer
  reported as resolved. Scope changes (frameworks, FIPS, catalog) are flagged.
- Failed reads are reported as one line (status, reason, the API's message).
  Response headers and Python tracebacks, which held request IDs and local
  file paths, no longer reach reports.
- compare lists every finding the newer run no longer produces, including
  ones that passed before (lost coverage).
- Exceptions with a date-only expiry last through that day (UTC).
- CSV output cannot start a spreadsheet formula.
- Control text checked against primary sources (deadlines, NIST SP 800-52,
  FIPS, encryption, CNSA 2.0).
- kubernetes.core dependency narrowed to the tested 7.x.
- PQC-KEX-01 and PQC-KEX-02 report MANUAL, never PASS, when FIPS mode is on
  or unreadable. Red Hat's FIPS build of Go allows only P-256, P-384 and
  P-521, and Red Hat states control-plane ML-KEM is not supported in FIPS
  mode, so a configuration-based PASS could be false.
- PQC-TLS-04 renamed "TLS 1.2 minimum (no TLS 1.0 or 1.1)". It is the
  classical baseline; passing results below TLS 1.3 are marked not PQC-ready.
- PQC-TLS-05 and the weakness notes now say which flagged suites NIST
  disallows (3DES, PKCS#1 v1.5 RSA key transport) and which it still permits
  (CBC, HMAC-SHA1).
- PQC-FIPS-01 no longer claims FIPS clusters use SecP256r1MLKEM768.
- Reports: "Controls met" is now "Checks passed", with control titles and notes.

## 0.1.0

- Read-only audit of OpenShift 4.x and 5.x PQC posture: TLS minimums per
  surface (control plane, ingress, kubelet), legacy protocols, weak suites,
  ML-KEM key exchange, CNSA 2.0 (optional), TLS profile and adherence
  configuration, FIPS mode, etcd encryption at rest, certificate signatures,
  strength and expiry.
- Reports: HTML, Markdown, JSON, CSV, POA&M CSV, evidence and a break-glass
  restore point per run. Run comparison.
- Access check through SelfSubjectAccessReview; read-only auditor RBAC.
