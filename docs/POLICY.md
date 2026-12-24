# Rego policy (OPA)

`policy/` judges a CycloneDX CBOM against the same dated profiles as the
audit ([PROFILES.md](PROFILES.md)), in Open Policy Agent. Use it to gate a
pipeline on a CBOM, from this project or a vendor.

It gives the same answer as the audit for the same date. By default both
judge as of the CBOM's own timestamp (when the evidence was collected). The
tests compare the two on every test CBOM, every profile and dates either side
of each deadline.

## 1. Install OPA

```sh
just setup-dev      # first time: venv, dev tools and OPA
just tools          # OPA only, into .venv/bin (nothing system-wide)
```

`tools.yml` downloads the OPA version pinned in `config/tools.yml` and checks
its SHA-256 before using it. After `just setup-dev`, `just doctor` reports a
missing or wrong version.

Already have OPA 1.x? It works too: use `opa` in place of `.venv/bin/opa`.

## 2. Get a CBOM

Each audit writes one: `reports/<time>/cbom.json`. Or use a vendor's
CycloneDX 1.6/1.7 CBOM.

## 3. Run it

```sh
# Worst verdict and counts per profile (as of the CBOM's timestamp, the audit's default profiles)
.venv/bin/opa eval -f pretty -d policy -i reports/<time>/cbom.json 'data.ocp_pqc.profiles.summary'

# Rows that fail (disallowed) and rows to plan for (deprecated, needs evidence)
.venv/bin/opa eval -f pretty -d policy -i cbom.json 'data.ocp_pqc.profiles.deny'
.venv/bin/opa eval -f pretty -d policy -i cbom.json 'data.ocp_pqc.profiles.warn'

# Another date or other profiles
.venv/bin/opa eval -f pretty -d policy -i cbom.json \
  'data.ocp_pqc.profiles.evaluate_at("2031-01-01", ["nist-ir-8547", "pci-dss-12.3.3"])'
```

Profile ids: `nist-ir-8547`, `us-federal`, `bsi-tr-02102`, `eu-pqc-high-risk`,
`eu-pqc-medium-risk`, `pci-dss-12.3.3`.

## 4. Fail a pipeline

```sh
.venv/bin/opa eval -d policy -i cbom.json --fail-defined 'data.ocp_pqc.profiles.deny[_]'
```

Exit code 1 means at least one row is disallowed, or a profile id is wrong.

To set the date and profiles for `summary`, `deny` and `warn`, add one more
data file:

```sh
echo '{"ocp_pqc_params": {"on": "2031-01-01", "selected": ["nist-ir-8547"]}}' > params.json
.venv/bin/opa eval -d policy -d params.json -i cbom.json 'data.ocp_pqc.profiles.deny'
```

## What it returns

| Rule | What |
|---|---|
| `summary` | Date judged, and per profile: worst verdict, its label, counts |
| `evaluation` | Full results: every use, grouped rows, next change and source section per row |
| `evaluate_at(date, ids)` | `evaluation` for another date and profiles |
| `uses` | Every use of cryptography found in the CBOM |
| `deny` | One message per disallowed row, and per unknown profile id |
| `warn` | One message per deprecated or needs-evidence row |

Missing evidence is never allowed: a use the CBOM cannot describe is
"needs evidence" (or "needs review"), never "allowed".

## Change a profile

The policy reads the profiles from `policy/data.json`, generated from the
profile YAML. After you change a profile:

```sh
just policy-data    # regenerate policy/data.json
just policy-test    # compile, format, OPA tests, data current
just check          # everything, including the Python-Rego comparison
```

CI fails if `policy/data.json` is out of date. Profile patterns may use only
`*` and `?`: the generator refuses other wildcards, because OPA and Python
read them differently.
