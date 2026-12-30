package ingestion

import (
	"context"
	"testing"
)

// tokenStore records which REST-secret issuance Enroll asked for.
type tokenStore struct {
	*enrollStore
	rotated, issuedIfAbsent []string
}

func (s *tokenStore) RotateAgentRESTToken(ctx context.Context, agentID string) (string, error) {
	s.rotated = append(s.rotated, agentID)
	return "rotated-" + agentID, nil
}

func (s *tokenStore) IssueAgentRESTTokenIfAbsent(ctx context.Context, agentID string) (string, error) {
	s.issuedIfAbsent = append(s.issuedIfAbsent, agentID)
	return "", nil // 既に持っている端末
}

// 登録（登録トークン）では、秘密値を必ず入れ替えて返す。
//
// 「持っていなければ発行」にすると、応答を保存し損ねて登録をやり直した
// 端末は、既に発行済みなので何も受け取れず、enforce では REST が永久に
// 401 になります。
func TestEnroll_FreshEnrollmentAlwaysReturnsAToken(t *testing.T) {
	st := &tokenStore{enrollStore: newEnrollStore()}
	srv := &Server{store: st}
	for i := 0; i < 2; i++ { // 2 回目は「保存し損ねた後の再試行」
		resp, err := enrollWithServer(t, srv, installerID, "tok")
		if err != nil {
			t.Fatalf("Enroll %d: %v", i+1, err)
		}
		if resp.GetAgentToken() == "" {
			t.Fatalf("Enroll %d: 秘密値が返らなかった", i+1)
		}
	}
	if len(st.rotated) != 2 || len(st.issuedIfAbsent) != 0 {
		t.Errorf("rotate=%v issueIfAbsent=%v (登録では毎回入れ替えるはず)", st.rotated, st.issuedIfAbsent)
	}
}

// 証明書の更新では入れ替えない。入れ替えると、端末が保存に失敗した時点で
// 手元の値が効かなくなります。
func TestEnroll_RenewalDoesNotRotateTheToken(t *testing.T) {
	st := &tokenStore{enrollStore: newEnrollStore()}
	resp, err := enrollWithServer(t, &Server{store: st}, installerID, "renew:abc")
	if err != nil {
		t.Fatalf("Enroll (renew): %v", err)
	}
	if len(st.rotated) != 0 || len(st.issuedIfAbsent) != 1 {
		t.Errorf("rotate=%v issueIfAbsent=%v (更新では入れ替えないはず)", st.rotated, st.issuedIfAbsent)
	}
	if resp.GetAgentToken() != "" {
		t.Errorf("既に持っている端末に、更新で別の秘密値が返った: %q", resp.GetAgentToken())
	}
}
