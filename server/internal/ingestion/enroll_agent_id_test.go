package ingestion

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// enrollStore records what Enroll and Heartbeat asked of the store. It stands
// in for the agents rows the real store would have: issued maps an agent ID to
// the public-key hash its certificate was issued for (cert_issued_at /
// cert_pubkey_sha256); "" means issued before keys were recorded.
type enrollStore struct {
	covStubStore

	mu        sync.Mutex
	issued    map[string]string
	badToken  bool
	tokenErr  error // VerifyEnrollmentToken could not check (DB down)
	signErr   error
	claimErr  error
	signedAs  []string
	upserted  []string
	lastSeen  []string
	claims    []string
	keys      map[string]string // RecordCertKey
	verifies  int               // VerifyEnrollmentToken calls
	verifyKey string            // the key hash VerifyEnrollmentToken was given
	// renewalOwner is the existing row a "renew:" token belongs to. Like the real
	// store (#1311), SignCSR returns it instead of the proposed ID.
	renewalOwner string
	// rows are agents rows that exist without a certificate (a heartbeat
	// created them). AgentCertPins reports found for these and for issued.
	rows map[string]bool
	// released records ReleaseAgentCertClaim calls as "id new=<rowWasNew>".
	released []string
}

func (s *enrollStore) VerifyEnrollmentToken(ctx context.Context, token, keyHash string) error {
	s.mu.Lock()
	s.verifies++
	s.verifyKey = keyHash
	s.mu.Unlock()
	if s.badToken {
		return store.ErrInvalidEnrollmentToken
	}
	return s.tokenErr
}

func (s *enrollStore) ClaimAgentCert(ctx context.Context, agentID, keyHash, hostname, osType string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claims = append(s.claims, agentID)
	if s.claimErr != nil {
		return false, s.claimErr
	}
	if prev, ok := s.issued[agentID]; ok && prev != keyHash {
		return false, nil
	}
	s.issued[agentID] = keyHash
	return true, nil
}

func (s *enrollStore) RecordCertKey(ctx context.Context, agentID, keyHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		s.keys = map[string]string{}
	}
	s.keys[agentID] = keyHash
	return nil
}

// 指紋の照合はこのテストの対象ではない（cert_pin_test.go が見る）。
// このスタブは requireClientCert=false のまま使われるので、照合は呼ばれない。
func (s *enrollStore) AgentCertPins(ctx context.Context, agentID string) (AgentCertPin, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.issued[agentID]
	return AgentCertPin{Current: cur}, ok || s.rows[agentID], nil
}

func (s *enrollStore) ReleaseAgentCertClaim(ctx context.Context, agentID, keyHash string, rowWasNew bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issued[agentID] == keyHash {
		delete(s.issued, agentID)
	}
	s.released = append(s.released, fmt.Sprintf("%s new=%v", agentID, rowWasNew))
	return nil
}
func (s *enrollStore) PinAgentCertKey(ctx context.Context, agentID, keyHash string) (bool, error) {
	return true, nil
}
func (s *enrollStore) ClearPrevCertKey(ctx context.Context, agentID string) error { return nil }

func (s *enrollStore) SignCSR(ctx context.Context, token, agentID, csr string, _ store.RenewalProof) (string, string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signErr != nil {
		return "", "", "", s.signErr
	}
	if strings.HasPrefix(token, "renew:") && s.renewalOwner != "" {
		agentID = s.renewalOwner
	}
	s.signedAs = append(s.signedAs, agentID)
	return "cert", "ca", agentID, nil
}

func (s *enrollStore) UpsertAgent(ctx context.Context, a *AgentRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upserted = append(s.upserted, a.ID)
	return nil
}

func (s *enrollStore) UpdateLastSeen(ctx context.Context, agentID, hostname string, ips []string, agentVersion, osVersion, osType string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSeen = append(s.lastSeen, agentID)
	return nil
}

func (s *enrollStore) UpdateCertExpiry(ctx context.Context, agentID string, notAfter time.Time) error {
	return nil
}

func newEnrollStore() *enrollStore { return &enrollStore{issued: map[string]string{}} }

// testKey / testCSR build a real CSR: Enroll now hashes the CSR's public key
// (the claim is bound to it), so a placeholder string no longer passes.
func testKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func csrFor(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "test"},
	}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func testCSR(t *testing.T) string { return csrFor(t, testKey(t)) }

func enrollWith(t *testing.T, st *enrollStore, agentID, token, csr string) (*v1.EnrollResponse, error) {
	t.Helper()
	ctx := context.Background()
	if agentID != "" {
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("x-agent-id", agentID))
	}
	srv := &Server{store: st}
	return srv.Enroll(ctx, &v1.EnrollRequest{EnrollmentToken: token, Hostname: "WIN-1", Csr: csr})
}

// enrollWithServer は store を差し替えた Server で Enroll を呼ぶ。
func enrollWithServer(t *testing.T, srv *Server, agentID, token string) (*v1.EnrollResponse, error) {
	t.Helper()
	ctx := context.Background()
	if agentID != "" {
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("x-agent-id", agentID))
	}
	return srv.Enroll(ctx, &v1.EnrollRequest{EnrollmentToken: token, Hostname: "WIN-1", Csr: testCSR(t)})
}

func enrollAs(t *testing.T, st *enrollStore, agentID, token string) (*v1.EnrollResponse, error) {
	t.Helper()
	return enrollWith(t, st, agentID, token, testCSR(t))
}

const installerID = "0b5d4bb4-3c1e-4c4e-9d9b-6f2f7d1c6a11"

// install.ps1 / install.sh generate the agent ID themselves, and the first
// heartbeat creates the agents row under it. Enrolling afterwards used to mint
// a second ID, so the endpoint turned into two rows. The ID the installer wrote
// must survive enrollment.
func TestEnroll_KeepsAnIDThatWasNeverIssuedACert(t *testing.T) {
	st := newEnrollStore()
	resp, err := enrollAs(t, st, installerID, "tok")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.GetAgentId() != installerID {
		t.Errorf("agent_id = %q, want the installer's %q", resp.GetAgentId(), installerID)
	}
	if len(st.signedAs) != 1 || st.signedAs[0] != installerID {
		t.Errorf("certificate signed for %v, want [%s] (the CN is how mTLS identifies the agent)", st.signedAs, installerID)
	}
	if len(st.upserted) != 1 || st.upserted[0] != installerID {
		t.Errorf("row upserted as %v, want [%s]", st.upserted, installerID)
	}
}

// An ID that already holds a certificate belongs to an enrolled agent. The
// enrollment token must not let its holder obtain a certificate for it.
func TestEnroll_DoesNotHandOutACertForAnEnrolledID(t *testing.T) {
	st := newEnrollStore()
	st.issued[installerID] = "another-key"
	resp, err := enrollAs(t, st, installerID, "tok")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.GetAgentId() == installerID {
		t.Fatal("an enrollment token re-issued a certificate for an ID that already has one")
	}
	if !validAgentID(resp.GetAgentId()) {
		t.Errorf("fresh agent_id %q is not a UUID", resp.GetAgentId())
	}
}

// Renewal calls Enroll with "renew:<token>". It used to be signed for a freshly
// generated ID, which SignCSR's renewal-token check can never match.
func TestEnroll_RenewalIsSignedForTheRenewingAgent(t *testing.T) {
	st := newEnrollStore()
	st.issued[installerID] = "another-key"
	resp, err := enrollAs(t, st, installerID, "renew:abc")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.GetAgentId() != installerID || st.signedAs[0] != installerID {
		t.Errorf("renewal signed for %v / returned %q, want %s", st.signedAs, resp.GetAgentId(), installerID)
	}
}

// An agent that renews without x-agent-id (older builds) must keep its ID: the
// renewal token names the row (#1311). Minting a new ID would change the CN and
// split the endpoint into two agents. The renewed key is recorded on the
// existing row, and no fresh ID is claimed.
func TestEnroll_RenewalWithoutXAgentIDKeepsTheTokensAgent(t *testing.T) {
	st := newEnrollStore()
	st.renewalOwner = installerID
	resp, err := enrollAs(t, st, "", "renew:abc")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.GetAgentId() != installerID {
		t.Errorf("agent_id = %q, want the renewal token's agent %q", resp.GetAgentId(), installerID)
	}
	if len(st.upserted) != 1 || st.upserted[0] != installerID {
		t.Errorf("row upserted as %v, want [%s]", st.upserted, installerID)
	}
	if len(st.claims) != 0 {
		t.Errorf("renewal claimed %v; the renewing row is already issued", st.claims)
	}
	if _, ok := st.keys[installerID]; !ok {
		t.Errorf("renewed key not recorded on %s (keys=%v)", installerID, st.keys)
	}
}

// Without x-agent-id (the `edr-agent --enroll` path) the server still assigns.
func TestEnroll_AssignsAnIDWhenNoneIsClaimed(t *testing.T) {
	st := newEnrollStore()
	resp, err := enrollAs(t, st, "", "tok")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if !validAgentID(resp.GetAgentId()) {
		t.Errorf("agent_id %q is not a UUID", resp.GetAgentId())
	}
}

func TestEnroll_RejectsANonUUIDClaim(t *testing.T) {
	st := newEnrollStore()
	_, err := enrollAs(t, st, "WIN-1", "tok")
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("err = %v, want InvalidArgument", err)
	}
	if len(st.signedAs) != 0 {
		t.Error("a certificate was signed for a non-UUID ID")
	}
}

// Confirms the 2026-09-26 observation: an agent that never enrolled still gets
// an agents row, because Heartbeat hands an unknown ID straight to
// UpdateLastSeen (an INSERT … ON CONFLICT upsert). This is the only thing that
// made install.ps1 endpoints visible at all, and why their reports 500'd until
// the first heartbeat landed. Kept deliberately — see
// docs/技術的負債と改善計画.md (P1-13).
func TestHeartbeat_UnknownIDReachesTheUpsert(t *testing.T) {
	st := newEnrollStore()
	srv := &Server{store: st}
	if _, err := srv.Heartbeat(context.Background(), &v1.HeartbeatRequest{AgentId: installerID}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if len(st.lastSeen) != 1 || st.lastSeen[0] != installerID {
		t.Errorf("UpdateLastSeen called with %v, want [%s]", st.lastSeen, installerID)
	}
}

// The claim is bound to the key in the CSR. An endpoint that enrolled but never
// got (or failed to save) the certificate retries with the same key; it must
// keep its ID rather than be split into a second row.
func TestEnroll_SameKeyRetryKeepsTheID(t *testing.T) {
	st := newEnrollStore()
	k := testKey(t)
	for i := 0; i < 2; i++ {
		resp, err := enrollWith(t, st, installerID, "tok", csrFor(t, k))
		if err != nil {
			t.Fatalf("Enroll #%d: %v", i+1, err)
		}
		if resp.GetAgentId() != installerID {
			t.Fatalf("Enroll #%d: agent_id = %q, want %s", i+1, resp.GetAgentId(), installerID)
		}
	}
	// A different key is someone else: the ID is not handed over.
	resp, err := enrollWith(t, st, installerID, "tok", testCSR(t))
	if err != nil {
		t.Fatalf("Enroll (other key): %v", err)
	}
	if resp.GetAgentId() == installerID {
		t.Fatal("a different key obtained a certificate for an ID already issued to another key")
	}
}

// Rows marked issued by migration 493 (from cert_not_after) have no recorded
// key: only renewal may re-issue them.
func TestEnroll_IssuedWithoutRecordedKeyIsNotHandedOver(t *testing.T) {
	st := newEnrollStore()
	st.issued[installerID] = ""
	resp, err := enrollAs(t, st, installerID, "tok")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.GetAgentId() == installerID {
		t.Fatal("an ID issued before keys were recorded was handed to an enrollment token")
	}
}

// The token is checked before any agents row is touched: without it, a caller
// could claim a not-yet-enrolled endpoint's ID and push it onto a new one.
func TestEnroll_BadTokenTouchesNoRow(t *testing.T) {
	st := newEnrollStore()
	st.badToken = true
	_, err := enrollAs(t, st, installerID, "wrong")
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("err = %v, want PermissionDenied", err)
	}
	if len(st.claims) != 0 || len(st.signedAs) != 0 || len(st.upserted) != 0 {
		t.Errorf("claims=%v signed=%v upserted=%v, want none", st.claims, st.signedAs, st.upserted)
	}
}

// PermissionDenied is reserved for "this token is refused": the agent sets
// the token aside on it and stops retrying. A failure to *check* the token,
// or to sign after the token passed, must not tell it that.
func TestEnroll_OnlyARefusedTokenIsPermissionDenied(t *testing.T) {
	st := newEnrollStore()
	st.tokenErr = errors.New("トークン検証失敗: db down")
	if _, err := enrollAs(t, st, installerID, "tok"); status.Code(err) != codes.Unavailable {
		t.Errorf("token check failed: err = %v, want Unavailable", err)
	}

	st = newEnrollStore()
	st.signErr = errors.New("CA証明書の読み込みに失敗しました")
	if _, err := enrollAs(t, st, installerID, "tok"); status.Code(err) != codes.Internal {
		t.Errorf("signing failed: err = %v, want Internal", err)
	}
}

// A DB error while claiming fails closed: no certificate, no fallback to the
// claimed ID.
func TestEnroll_ClaimErrorFailsClosed(t *testing.T) {
	st := newEnrollStore()
	st.claimErr = errors.New("db down")
	_, err := enrollAs(t, st, installerID, "tok")
	if status.Code(err) != codes.Internal {
		t.Fatalf("err = %v, want Internal", err)
	}
	if len(st.signedAs) != 0 {
		t.Error("a certificate was signed although the ID could not be claimed")
	}
}

// A server-assigned ID is recorded as issued too, so it cannot later be
// claimed by another key through the enrollment token.
func TestEnroll_AssignedIDIsRecordedAsIssued(t *testing.T) {
	st := newEnrollStore()
	resp, err := enrollAs(t, st, "", "tok")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if _, ok := st.issued[resp.GetAgentId()]; !ok {
		t.Errorf("assigned ID %s was not recorded as issued", resp.GetAgentId())
	}
}

// x-agent-id is canonicalised: the CN and every string-keyed map must see one
// spelling of the UUID.
func TestEnroll_ClaimedIDIsCanonicalised(t *testing.T) {
	st := newEnrollStore()
	resp, err := enrollAs(t, st, "{"+strings.ToUpper(installerID)+"}", "tok")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.GetAgentId() != installerID || st.signedAs[0] != installerID {
		t.Errorf("agent_id %q / signed %v, want canonical %s", resp.GetAgentId(), st.signedAs, installerID)
	}
}

// Renewal records the new key so a later same-key retry matches it.
func TestEnroll_RenewalRecordsTheNewKey(t *testing.T) {
	st := newEnrollStore()
	st.issued[installerID] = "old-key"
	if _, err := enrollAs(t, st, installerID, "renew:abc"); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if k := st.keys[installerID]; k == "" || k == "old-key" {
		t.Errorf("RecordCertKey got %q, want the renewing CSR's key", k)
	}
}

func TestEnroll_RejectsAnUnparseableCSR(t *testing.T) {
	st := newEnrollStore()
	_, err := enrollWith(t, st, installerID, "tok", "csr")
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("err = %v, want InvalidArgument", err)
	}
	if len(st.claims) != 0 {
		t.Error("an unparseable CSR claimed an ID")
	}
}

// 1 回限りの登録トークン（migration 521）を使い切った後でも、同じ鍵の再試行
// （署名の応答が届かなかった端末）は通す。その判断には鍵が要るので、事前照合に
// CSR の鍵の指紋を渡していること。渡さないと、端末は自分の再試行で締め出される。
func TestEnroll_PassesTheCSRKeyToTheTokenCheck(t *testing.T) {
	st := newEnrollStore()
	k := testKey(t)
	csr := csrFor(t, k)
	if _, err := enrollWith(t, st, "", "edr_et_x", csr); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	want, err := csrPublicKeySHA256(csr)
	if err != nil {
		t.Fatal(err)
	}
	if st.verifyKey == "" || st.verifyKey != want {
		t.Errorf("VerifyEnrollmentToken got key %q, want the CSR's %q", st.verifyKey, want)
	}
}

// 9091 は証明書なしで届く。共通トークンでの登録は、CSR を読む（公開鍵の検証を
// する）前にトークンを確かめる。トークンを持たない相手に鍵の検証をさせない。
func TestEnroll_LegacyTokenIsCheckedBeforeTheCSRIsParsed(t *testing.T) {
	st := newEnrollStore()
	st.badToken = true
	_, err := enrollWith(t, st, "", "not-the-token", "not a CSR")
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("bad legacy token with a broken CSR: code = %v (%v), want PermissionDenied", status.Code(err), err)
	}
	if st.verifyKey != "" {
		t.Errorf("the legacy check was given a key hash %q; the CSR should not be read first", st.verifyKey)
	}
}

// 事前照合を通ったのに署名口がトークンを断った（同じトークンの最後の 1 回を
// 別の端末に取られた）とき、この要求が押さえた ID の印は外す。残すと、証明書の
// 出ていない ID が「発行済み」に見え、移行の集計を誤らせる（Codex の指摘）。
func TestEnroll_TokenRaceLoserReleasesItsClaim(t *testing.T) {
	for _, tc := range []struct {
		name    string
		heartbt bool // a heartbeat created the row before enrollment
		want    string
	}{
		{"fresh row", false, installerID + " new=true"},
		{"heartbeat row", true, installerID + " new=false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newEnrollStore()
			if tc.heartbt {
				st.rows = map[string]bool{installerID: true}
			}
			st.signErr = fmt.Errorf("%w: 使い切りました", store.ErrInvalidEnrollmentToken)
			if _, err := enrollAs(t, st, installerID, store.EnrollmentTokenPrefix+"x"); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("err = %v, want PermissionDenied", err)
			}
			if len(st.released) != 1 || st.released[0] != tc.want {
				t.Errorf("released = %v, want [%s]", st.released, tc.want)
			}
			if _, still := st.issued[installerID]; still {
				t.Error("the refused enrollment's claim is still recorded as issued")
			}
		})
	}
}

// 外すのはこの要求が付けた印だけ。前から同じ鍵で発行済みの ID（応答を
// 受け取れなかった端末の再試行）、署名口の一時的な失敗、更新では外さない。
func TestEnroll_ClaimIsKeptUnlessThisRequestMadeItAndTheTokenWasRefused(t *testing.T) {
	refused := fmt.Errorf("%w: 失効", store.ErrInvalidEnrollmentToken)

	// 同じ鍵で発行済み
	st := newEnrollStore()
	k := testKey(t)
	csr := csrFor(t, k)
	if _, err := enrollWith(t, st, installerID, "tok", csr); err != nil {
		t.Fatal(err)
	}
	st.signErr = refused
	if _, err := enrollWith(t, st, installerID, "tok", csr); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("err = %v", err)
	}
	if len(st.released) != 0 || st.issued[installerID] == "" {
		t.Errorf("an earlier issuance was released: released=%v issued=%q", st.released, st.issued[installerID])
	}

	// 署名口が一時的に失敗（トークンは断られていない）
	st = newEnrollStore()
	st.signErr = errors.New("CA証明書の読み込みに失敗しました")
	_, _ = enrollAs(t, st, installerID, "tok")
	if len(st.released) != 0 {
		t.Errorf("released on a non-token failure: %v", st.released)
	}

	// 更新
	st = newEnrollStore()
	st.issued[installerID] = "old"
	st.signErr = refused
	_, _ = enrollAs(t, st, installerID, "renew:x")
	if len(st.released) != 0 {
		t.Errorf("released on renewal: %v", st.released)
	}
}
