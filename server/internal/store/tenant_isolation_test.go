package store

import (
	"strings"
	"testing"
)

// **スーパーユーザで繋いでいる間は、方針を書いても効いていない。**
// これが既定の配備（POSTGRES_USER: edr、APP_DATABASE_URL 未設定）の状態で、
// 台帳 P1-4 の「残＝最終有効化はオペレータ待ち」が指しているもの。
func TestASuperuserConnectionIsNotEnforcing(t *testing.T) {
	st := TenantIsolationState{Role: "edr", BypassesRLS: true, ForcedTables: 4}
	if st.Enforced() {
		t.Fatal("RLS を素通りするロールで「効いている」と判定した")
	}
	if !strings.Contains(st.Reason(), "APP_DATABASE_URL") {
		t.Errorf("次にやることが書かれていない: %q", st.Reason())
	}
	if !strings.Contains(st.Reason(), "edr") {
		t.Errorf("どのロールの話か分からない: %q", st.Reason())
	}
}

func TestANonBypassingRoleWithPoliciesIsEnforcing(t *testing.T) {
	st := TenantIsolationState{Role: "edr_app", BypassesRLS: false, ForcedTables: 4}
	if !st.Enforced() {
		t.Fatalf("効いているはずが効いていない判定: %s", st.Reason())
	}
	if st.Reason() != "" {
		t.Errorf("効いているのに理由が出ている: %q", st.Reason())
	}
}

// マイグレーションが当たっていなければ、ロールが正しくても効かない。
func TestARoleWithoutAnyForcedTableIsNotEnforcing(t *testing.T) {
	st := TenantIsolationState{Role: "edr_app", BypassesRLS: false, ForcedTables: 0}
	if st.Enforced() {
		t.Fatal("方針の載った表が 1 つも無いのに「効いている」と判定した")
	}
	if !strings.Contains(st.Reason(), "マイグレーション") {
		t.Errorf("理由が分からない: %q", st.Reason())
	}
}

// **「確かめられなかった」を「効いている」に倒さない。**
// ここを緑にすると、分離が落ちている系が正常に見える。
func TestAFailedProbeIsNeitherEnforcedNorSilent(t *testing.T) {
	st := TenantIsolationState{ProbeError: "connection refused"}
	if st.Enforced() {
		t.Fatal("検査できなかったのに「効いている」と判定した")
	}
	r := st.Reason()
	if !strings.Contains(r, "確認できません") || !strings.Contains(r, "connection refused") {
		t.Errorf("確かめられなかったことが伝わらない: %q", r)
	}
}

// 検査できなかったことを、素通りの理由と混同しない。
func TestAFailedProbeDoesNotClaimTheRoleBypasses(t *testing.T) {
	st := TenantIsolationState{ProbeError: "timeout"}
	if strings.Contains(st.Reason(), "素通り") {
		t.Errorf("確かめていないのにロールのせいにしている: %q", st.Reason())
	}
}
