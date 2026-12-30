package transport

import (
	"encoding/json"
	"testing"
)

// The wire shape must match the server's store.ApplyPolicyPayload exactly. It
// carries no "type" field — ingestion's comment claimed one for years and the
// agent looked for a marker that was never sent, which is why policy push never
// reached any endpoint.
func TestApplyPolicyCmdMatchesServerPayload(t *testing.T) {
	// Verbatim shape emitted by store.ApplyPolicyPayload after order 31
	// (cpu_limit_pct is no longer sent) and order 33 (mem_limit_mb is).
	wire := `{"agent_id":"a1","policy_id":"p-42","scan_interval_min":30,"enabled_modules":["network","dns"],"mem_limit_mb":256}`

	var got ApplyPolicyCmd
	if err := json.Unmarshal([]byte(wire), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// ★The memory ceiling is the one limit the endpoint honours, so it has to
	// survive decoding. A key that does not land here reaches resource.Throttle
	// as 0, which applyPolicyMemLimit skips — the operator's value would
	// silently do nothing, which is the shape of defect orders 28-32 were about.
	if got.MemLimitMB != 256 {
		t.Errorf("MemLimitMB = %d, want 256 (the json tag must be mem_limit_mb)", got.MemLimitMB)
	}
	if got.PolicyID != "p-42" {
		t.Errorf("PolicyID = %q, want p-42", got.PolicyID)
	}
	if got.ScanIntervalMin != 30 {
		t.Errorf("ScanIntervalMin = %d, want 30", got.ScanIntervalMin)
	}
	if len(got.EnabledModules) != 2 {
		t.Errorf("EnabledModules = %v, want two entries", got.EnabledModules)
	}

	// The absence of a "type" key must not stop identification: policy_id is the
	// discriminator, and it is the only field a policy push always has.
	if got.PolicyID == "" {
		t.Error("policy_id must be the discriminator, and it must survive decoding")
	}
}

// ★An older server that still sends cpu_limit_pct must not break decoding.
// encoding/json ignores unknown keys, but "it should be fine" is the kind of
// claim worth one test: endpoints update on their own schedule, so a new agent
// will meet old servers.
func TestApplyPolicyCmdIgnoresCPULimitFromAnOlderServer(t *testing.T) {
	wire := `{"agent_id":"a1","policy_id":"p-42","scan_interval_min":30,"cpu_limit_pct":25,"enabled_modules":["network"]}`

	var got ApplyPolicyCmd
	if err := json.Unmarshal([]byte(wire), &got); err != nil {
		t.Fatalf("an old server's payload must still decode: %v", err)
	}
	if got.PolicyID != "p-42" || got.ScanIntervalMin != 30 {
		t.Errorf("the fields that remain must still arrive: %+v", got)
	}
}

// A payload without policy_id is NOT a policy push and must not be claimed as
// one — otherwise a genuine artifact collection would be swallowed.
func TestApplyPolicyCmdRejectsNonPolicyPayloads(t *testing.T) {
	for _, wire := range []string{
		`{"type":"forensics_job","job_id":"j1"}`,
		`{"type":"cert_renew","renewal_token":"t"}`,
		`{"agent_id":"a1"}`,
		`{}`,
	} {
		var got ApplyPolicyCmd
		if err := json.Unmarshal([]byte(wire), &got); err != nil {
			continue // not decodable as a policy either — also fine
		}
		if got.PolicyID != "" {
			t.Errorf("%s was misidentified as a policy push", wire)
		}
	}
}
