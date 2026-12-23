# opa test policy
# Small CBOMs that pin the rules that matter most. The full comparison with
# profiles.py is tests/unit/test_rego_parity.py.
package ocp_pqc.profiles_test

import data.ocp_pqc.profiles

alg(ref, name, props) := {"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": {
	"assetType": "algorithm", "algorithmProperties": props,
}}

tls13_service(groups) := {
	"services": [{"bom-ref": "svc:api", "name": "api", "description": "API"}],
	"components": [{"type": "cryptographic-asset", "bom-ref": "crypto:protocol:api", "name": "TLS", "cryptoProperties": {
		"assetType": "protocol",
		"protocolProperties": {"type": "tls", "version": "1.3", "cipherSuites": [object.union(
			{"name": "TLS_AES_128_GCM_SHA256"},
			groups,
		)]},
	}}],
	"dependencies": [{"ref": "svc:api", "dependsOn": ["crypto:protocol:api"]}],
}

results(bom, id, day) := rs if {
	rs := profiles.evaluate_at(day, [id])[0].results with input as bom
}

verdict(rs, kind, name) := [r.verdict | some r in rs; r.kind == kind; r.name == name][0]

test_missing_tls13_groups_are_never_allowed if {
	every id in ["nist-ir-8547", "us-federal", "bsi-tr-02102", "eu-pqc-high-risk", "eu-pqc-medium-risk"] {
		v := verdict(results(tls13_service({}), id, "2026-12-22"), "key-exchange", "TLS 1.3 groups (not in the evidence)")
		v != "allowed"
	}
}

test_hybrid_group_allowed_and_classical_deprecated_on_the_nist_date if {
	bom := tls13_service({"tlsGroups": ["X25519MLKEM768", "X25519"]})
	verdict(results(bom, "nist-ir-8547", "2030-12-31"), "key-exchange", "X25519MLKEM768") == "allowed"
	verdict(results(bom, "nist-ir-8547", "2030-12-31"), "key-exchange", "X25519") == "allowed"
	verdict(results(bom, "nist-ir-8547", "2031-01-01"), "key-exchange", "X25519") == "deprecated"
	verdict(results(bom, "nist-ir-8547", "2035-12-31"), "key-exchange", "X25519") == "deprecated"
	verdict(results(bom, "nist-ir-8547", "2036-01-01"), "key-exchange", "X25519") == "disallowed"
}

test_next_change_is_reported if {
	bom := tls13_service({"tlsGroups": ["X25519"]})
	r := [r | some r in results(bom, "nist-ir-8547", "2026-12-22"); r.name == "X25519"][0]
	r.next.date == "2031-01-01"
	r.next.verdict == "deprecated"
}

test_unmatched_use_is_not_judged_never_allowed if {
	bom := {"components": [alg("crypto:algorithm:x", "MYSTERY-CIPHER", {"primitive": "other"})]}
	verdict(results(bom, "nist-ir-8547", "2026-12-22"), "algorithm", "MYSTERY-CIPHER") == "not_judged"
}

test_standalone_pq_algorithm_is_judged_by_its_primitive if {
	bom := {"components": [alg("crypto:algorithm:ml-kem-768", "ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768"})]}
	verdict(results(bom, "nist-ir-8547", "2026-12-22"), "key-exchange", "ML-KEM-768") == "allowed"
}

test_unknown_profile_is_refused if {
	not profiles.evaluate_at("2026-12-22", ["cnsa-2.0"]) with input as {}
	count(profiles.errors) == 1 with input as {} with data.ocp_pqc_params as {"selected": ["cnsa-2.0"]}
	some msg in profiles.deny with input as {} with data.ocp_pqc_params as {"selected": ["cnsa-2.0"]}
	contains(msg, "unknown profile \"cnsa-2.0\"")
}

test_params_pick_the_date_and_profiles if {
	s := profiles.summary with input as tls13_service({"tlsGroups": ["X25519"]})
		with data.ocp_pqc_params as {"on": "2036-01-01", "selected": ["nist-ir-8547"]}
	s.assessed_on == "2036-01-01"
	[p.id | some p in s.profiles] == ["nist-ir-8547"]
	s.profiles[0].worst == "disallowed"
}

test_disallowed_rows_deny_and_deprecated_rows_warn if {
	bom := tls13_service({"tlsGroups": ["X25519"]})
	d := profiles.deny with input as bom with data.ocp_pqc_params as {"on": "2036-01-01", "selected": ["nist-ir-8547"]}
	w := profiles.warn with input as bom with data.ocp_pqc_params as {"on": "2031-01-01", "selected": ["nist-ir-8547"]}
	count(d) == 1
	count(w) == 1
	some m in d
	startswith(m, "nist-ir-8547: ")
}

test_default_date_is_the_cbom_timestamp if {
	bom := object.union(tls13_service({"tlsGroups": ["X25519"]}), {"metadata": {"timestamp": "2036-01-02T03:04:05Z"}})
	s := profiles.summary with input as bom
	s.assessed_on == "2036-01-02"
}

test_default_date_without_a_timestamp_is_today if {
	s := profiles.summary with input as tls13_service({})
	s.assessed_on == time.format([time.now_ns(), "UTC", "2006-01-02"])
}

# Post-quantum is not approved: only the algorithms each source approves are allowed.
test_post_quantum_but_not_approved_is_never_allowed if {
	bom := {"components": [
		alg("crypto:algorithm:hqc", "HQC-128", {"primitive": "kem", "algorithmFamily": "HQC"}),
		alg("crypto:algorithm:frodo", "FrodoKEM-976", {"primitive": "kem", "algorithmFamily": "FrodoKEM"}),
		alg("crypto:algorithm:hqc-name", "HQC-256", {"primitive": "kem"}),
	]}
	every id in ["nist-ir-8547", "us-federal", "eu-pqc-high-risk", "eu-pqc-medium-risk"] {
		every name in ["HQC-128", "FrodoKEM-976", "HQC-256"] {
			verdict(results(bom, id, "2026-12-22"), "key-exchange", name) == "unknown"
		}
	}
}

test_hss_is_lms_and_allowed_by_nist_only_reviewed_by_us_federal if {
	bom := {"components": [alg("crypto:algorithm:hss", "HSS-SHA256-H10", {"primitive": "signature"})]}
	verdict(results(bom, "nist-ir-8547", "2026-12-22"), "public-key", "HSS-SHA256-H10") == "allowed"
	verdict(results(bom, "us-federal", "2026-12-22"), "public-key", "HSS-SHA256-H10") == "unknown"
}
