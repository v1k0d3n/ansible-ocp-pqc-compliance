# Reading the reports

## Statuses

| Status | Meaning | Counts as open |
|---|---|---|
| FAIL | Evidence shows the control is not met | yes |
| ERROR | Evidence could not be read. Treated as not met: fix access, then re-run | yes |
| MANUAL | Configuration looks right but needs a measurement or review ([VERIFY.md](VERIFY.md)) | yes |
| RISK_ACCEPTED | Not met, covered by an approved, unexpired risk acceptance | no |
| PASS | Evidence shows the control is met | no |
| NOT_APPLICABLE | Does not apply to this OpenShift version or the selected frameworks | no |

A control is **OPEN** if any finding is FAIL or ERROR, **NEEDS_REVIEW** if
any is MANUAL, **SATISFIED** when every finding passes or is not applicable.

Readiness checks (cluster operators settled, pool labels) are shown but not
scored.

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

## Checksums (integrity)

Every run folder has `SHA256SUMS.txt`: the SHA-256 of each file the audit
wrote (reports, findings, evidence, POA&M, break-glass). `just compare` adds
`SHA256SUMS-changes-since-<run>.txt` for the change report.

1. Record the manifest's own hash outside the folder. The audit prints it
   (`SHA-256 of SHA256SUMS.txt: ...`); AAP also keeps it in the job's
   `pqc_manifest_sha256` stat. Put it in your ticket or audit record.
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

## Comparing runs

```sh
just compare                                       # two newest runs
just compare -e pqc_compare_before=<run> -e pqc_compare_after=<run>
```

Writes `changes-since-<run>.md` and `.json` into the newer run: resolved,
regressed, new and still-open findings. Use it as the record that a fix worked.
