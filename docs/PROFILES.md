# Dated framework profiles

A profile judges the run's CBOM (`cbom.json`) against one framework's
dates. It answers: is this algorithm allowed today, and when does that
change? Results are in the report under "Framework profiles" and in
`findings.json` (`profiles`).

Profiles do not change the control findings or their counts.

## Available profiles

| Profile | Framework | Default |
|---|---|---|
| `nist-ir-8547` | NIST IR 8547 (final, October 2026) | On |
| `us-federal` | OMB M-26-15 and EO 14412 (U.S. federal HVAs and high-impact systems) | On |
| `bsi-tr-02102` | BSI TR-02102-1 and -2, version 2026-01 (Germany) | On |
| `eu-pqc-high-risk` | EU Coordinated Implementation Roadmap v1.1, high-risk use cases | On |
| `eu-pqc-medium-risk` | Same roadmap, medium-risk use cases | Off |
| `pci-dss-12.3.3` | PCI DSS v4.0.1 requirement 12.3.3 (inventory only) | Off |

CNSA 2.0 has no profile yet. NSA's source documents could not be checked
(the download server refuses automated clients). The `cnsa_2_0` framework
and control PQC-KEX-02 are still available.

## Choose profiles

1. Edit `pqc_profiles` in `config/settings.yml`, or pass it on the command line:

   ```sh
   just audit -e '{"pqc_profiles": ["nist-ir-8547", "pci-dss-12.3.3"]}'
   ```

2. Run the audit. An unknown profile name stops the run and lists the valid ones.

## Score a CBOM from somewhere else

Any CycloneDX 1.6 or 1.7 CBOM works, for example one a vendor sent you.
No cluster is contacted.

```sh
just score-cbom /path/to/cbom.json
just score-cbom /path/to/cbom.json -e '{"pqc_profiles": ["bsi-tr-02102"]}'
```

The result is in `reports/cbom-score-<time>/`: `profiles.md`, `profiles.json`
and `SHA256SUMS.txt`. A CBOM that is not CycloneDX 1.6/1.7, or that refers to
a component it does not define, is refused.

How components are read:

- Every component is judged, with or without a `bom-ref`. One without is
  listed under its position, e.g. `(component 3, no bom-ref)`, if it has no name.
- ML-KEM, ML-DSA and SLH-DSA are approved only with a parameter set their
  standard defines: ML-KEM-512/768/1024 (FIPS 203), ML-DSA-44/65/87
  (FIPS 204), SLH-DSA-SHA2 or SHAKE 128/192/256 s/f (FIPS 205). The set comes
  from the name or `parameterSetIdentifier`. Missing, unknown (`ML-KEM-999`),
  draft (`ML-KEM-768-ipd`) or conflicting sets need evidence, and the note
  says why.
- LMS and XMSS parameter sets (SP 800-208) are not checked. Confirm them
  yourself.

To do the same in a pipeline with Open Policy Agent: [POLICY.md](POLICY.md).

## Read the results

| Result | Means |
|---|---|
| Allowed (label varies: approved, recommended, meets) | The framework allows it on the assessment date |
| Deprecated (migrate by the deadline, transition due) | Allowed now, with a deadline. The "next change" column shows the date |
| Disallowed (not recommended, past the deadline) | Not allowed by the framework on the assessment date |
| Needs evidence / needs review | The inventory does not show what is used, or the framework leaves it to your assessor |
| Not judged | No rule in the profile covers it. Never counted as allowed |

- Post-quantum is not the same as approved. Each profile allows only the
  algorithms its source approves (for example, NIST IR 8547 approves ML-KEM
  for key establishment, not HQC or FrodoKEM yet). Any other post-quantum
  algorithm shows "needs evidence" for your assessor to review.
- Missing evidence is never counted as allowed. On OpenShift 4.x the TLS 1.3
  key exchange is not in the configuration, so it shows "needs evidence"
  unless you run `just audit-measure` ([MEASURE.md](MEASURE.md)).
- A cipher suite or group allowed at two TLS versions is judged once per
  version. A row's "Where" lists each endpoint once.
- Results are as of the day the evidence was collected (the CBOM's
  timestamp). To judge on another date, for example to see what 2031 looks
  like: `just audit -e pqc_assess_at=2031-01-01T00:00:00Z`. That date also
  applies to certificate expiry and to the expiry of risk acceptances.
- Each row cites the section of the source document. The wording is this
  project's summary. Check the source before relying on it.
- PCI DSS 12.3.3 checks the inventory, not the algorithms. Three parts of
  12.3.3 cannot be shown by a tool and are listed for your assessor. The
  report is evidence for 12.3.3, not a statement of PCI DSS compliance.

## Add or change a profile

1. Copy a file in
   `collections/ansible_collections/v1k0d3n/ocp_pqc/roles/assess/files/profiles/`.
2. Give every document a `url`, `version` and `checked` date, and every rule a
   `ref` to the section it comes from. The audit refuses a profile without them.
3. Rules are checked in order; the first match decides. `from` is the first
   day a verdict applies ("after 2030" means `from: "2031-01-01"`).
   To allow post-quantum algorithms, match the family the source names
   (`pq_family: ML-KEM`, or `[ML-DSA, SLH-DSA, LMS, XMSS]`), never `pq: true`
   alone. A hybrid's `pq_family` is its post-quantum part. For ML-KEM,
   ML-DSA and SLH-DSA, `pq_family` is set only when the parameter set is
   valid (see above). The tests refuse a rule that allows `pq: true`.
4. Add a test in `tests/unit/test_profiles.py` for each date boundary.
5. Run `just policy-data` so the Rego policy ([POLICY.md](POLICY.md)) gets the change.
6. Run `just check`.
