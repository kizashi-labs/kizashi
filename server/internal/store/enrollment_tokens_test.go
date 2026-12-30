package store_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/google/uuid"
)

// 期限と回数の付いた登録トークン（migration 521）の検査。
// どれも DB を使う（TEST_DATABASE_URL が無ければ skip）。

type enrollFixture struct {
	db     *store.DB
	s      *store.AgentStore
	caCert string
	caKey  string
}

func newEnrollFixture(t *testing.T) *enrollFixture {
	t.Helper()
	db := covTestDB(t)
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "enroll-token-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caKeyDER, _ := x509.MarshalPKCS8PrivateKey(caKey)
	f := &enrollFixture{db: db, s: store.NewAgentStore(db),
		caCert: filepath.Join(dir, "ca.crt"), caKey: filepath.Join(dir, "ca.key")}
	_ = os.WriteFile(f.caCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	_ = os.WriteFile(f.caKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKeyDER}), 0o600)
	return f
}

// newCSR returns a CSR for a fresh key.
func newCSR(t *testing.T) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// csrKeySHA256 is the fingerprint Enroll computes from a CSR.
func csrKeySHA256(t *testing.T, csrPEM string) string {
	t.Helper()
	b, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func (f *enrollFixture) sign(token, csr string) (string, error) {
	_, _, id, err := f.s.SignCSRWithCA(context.Background(), f.caCert, f.caKey, token, uuidNewStr(), csr, store.RenewalProof{})
	return id, err
}

func (f *enrollFixture) issue(t *testing.T, ttl time.Duration, maxUses int) (string, *store.EnrollmentToken) {
	t.Helper()
	plain, tok, err := f.s.IssueEnrollmentToken(context.Background(),
		store.AuditActor{UserID: "test-operator", IP: "192.0.2.1"}, "test "+t.Name(), ttl, maxUses)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	t.Cleanup(func() {
		_, _ = f.db.Pool().Exec(context.Background(), `DELETE FROM agent_enrollment_tokens WHERE id = $1::uuid`, tok.ID)
		_, _ = f.db.Pool().Exec(context.Background(), `DELETE FROM audit_logs WHERE resource_id = $1`, tok.ID)
	})
	return plain, tok
}

func (f *enrollFixture) useCount(t *testing.T, id string) int {
	t.Helper()
	var n int
	if err := f.db.Pool().QueryRow(context.Background(),
		`SELECT use_count FROM agent_enrollment_tokens WHERE id = $1::uuid`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *enrollFixture) auditActions(t *testing.T, id string) []string {
	t.Helper()
	rows, err := f.db.Pool().Query(context.Background(),
		`SELECT action FROM audit_logs WHERE resource_id = $1 ORDER BY timestamp, created_at`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		out = append(out, a)
	}
	return out
}

// pinLegacy sets the legacy token and deadline for the test and restores both.
func (f *enrollFixture) pinLegacy(t *testing.T, token string, until *time.Time) {
	t.Helper()
	ctx := context.Background()
	restore := func(key string) func() {
		var prev *string
		_ = f.db.Pool().QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, key).Scan(&prev)
		return func() {
			if prev == nil {
				_, _ = f.db.Pool().Exec(context.Background(), `DELETE FROM settings WHERE key = $1`, key)
				return
			}
			_, _ = f.db.Pool().Exec(context.Background(), `UPDATE settings SET value = $2 WHERE key = $1`, key, *prev)
		}
	}
	t.Cleanup(restore("enrollment_token"))
	t.Cleanup(restore("enrollment_token_legacy_until"))
	if _, err := f.db.Pool().Exec(ctx, `INSERT INTO settings (key, value) VALUES ('enrollment_token', $1)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, token); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetLegacyEnrollmentDeadline(ctx, store.AuditActor{UserID: "test-operator"}, until); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.db.Pool().Exec(context.Background(),
			`DELETE FROM audit_logs WHERE action = 'enrollment_token_legacy_deadline' AND user_id = 'test-operator'`)
	})
}

func TestEnrollmentToken_IssuedTokenEnrollsAndIsAudited(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	plain, tok := f.issue(t, 0, 0)

	if !strings.HasPrefix(plain, store.EnrollmentTokenPrefix) {
		t.Fatalf("token lacks the %q prefix", store.EnrollmentTokenPrefix)
	}
	if tok.MaxUses != store.DefaultEnrollmentTokenMaxUses {
		t.Errorf("max_uses = %d, want default %d", tok.MaxUses, store.DefaultEnrollmentTokenMaxUses)
	}
	if d := time.Until(tok.ExpiresAt); d < 23*time.Hour || d > 25*time.Hour {
		t.Errorf("expires in %v, want about 24h", d)
	}
	// 平文は保存しない。
	var stored int
	_ = f.db.Pool().QueryRow(ctx, `SELECT COUNT(*) FROM agent_enrollment_tokens
		WHERE token_sha256 = $1 OR label = $1`, plain).Scan(&stored)
	if stored != 0 {
		t.Error("the plaintext token is stored in agent_enrollment_tokens")
	}

	if err := f.s.VerifyEnrollmentToken(ctx, plain, ""); err != nil {
		t.Fatalf("verify fresh token: %v", err)
	}
	if f.useCount(t, tok.ID) != 0 {
		t.Error("VerifyEnrollmentToken consumed a use; only signing may")
	}
	if _, err := f.sign(plain, newCSR(t)); err != nil {
		t.Fatalf("sign with fresh token: %v", err)
	}
	if n := f.useCount(t, tok.ID); n != 1 {
		t.Errorf("use_count = %d after one enrollment, want 1", n)
	}
	got := strings.Join(f.auditActions(t, tok.ID), ",")
	if got != "enrollment_token_issue,enrollment_token_use" {
		t.Errorf("audit rows = %q, want issue then use", got)
	}
}

func TestEnrollmentToken_ExhaustedIsRefusedButSameKeyRetryIsNot(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	plain, tok := f.issue(t, time.Hour, 1)

	csr := newCSR(t)
	firstID, err := f.sign(plain, csr)
	if err != nil {
		t.Fatalf("first enrollment: %v", err)
	}
	// 別の鍵（別の端末）は断る。事前照合でも署名でも。
	if err := f.s.VerifyEnrollmentToken(ctx, plain, strings.Repeat("ab", 32)); !errors.Is(err, store.ErrEnrollmentTokenExhausted) {
		t.Errorf("verify by another key: err = %v, want ErrEnrollmentTokenExhausted", err)
	}
	if _, err := f.sign(plain, newCSR(t)); !errors.Is(err, store.ErrEnrollmentTokenExhausted) {
		t.Errorf("second enrollment by another key: err = %v, want ErrEnrollmentTokenExhausted", err)
	}
	// 同じ鍵の再試行（応答を受け取れなかった端末）は通し、数え直さない。
	if err := f.s.VerifyEnrollmentToken(ctx, plain, csrKeySHA256(t, csr)); err != nil {
		t.Errorf("verify by the same key: %v", err)
	}
	// **再試行は 1 回目の端末の ID で出る。** f.sign は毎回新しい ID を名乗る
	// （x-agent-id を送らない端末に ingestion が採番するのと同じ）。名乗った
	// ID で出すと、使い切ったトークンで端末が何台でも増える。
	for i := 0; i < 2; i++ {
		retryID, err := f.sign(plain, csr)
		if err != nil {
			t.Errorf("retry %d by the same key: %v", i+1, err)
		} else if retryID != firstID {
			t.Errorf("retry %d issued agent %q, want the first enrollment's %q", i+1, retryID, firstID)
		}
	}
	if n := f.useCount(t, tok.ID); n != 1 {
		t.Errorf("use_count = %d, want 1 (a same-key retry is the same use)", n)
	}
	// 断った試行は使用として記録しない。
	if got := strings.Join(f.auditActions(t, tok.ID), ","); got != "enrollment_token_issue,enrollment_token_use" {
		t.Errorf("audit rows = %q", got)
	}
}

// 1 回目がまだ確定していない間に、同じ鍵の再試行が届く（端末側で 1 回目が
// 時間切れになり、すぐ送り直した）。再試行は行ロックを待ち、1 回目の確定後に
// 「同じ鍵の再試行」として通らなければならない。ロックの前の snapshot で使用の
// 記録を読むと、記録は見えず use_count だけが新しく、「使い切り」で断られる。
func TestEnrollmentToken_SameKeyRetryWaitingOnTheFirstUseIsNotRefused(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	plain, tok := f.issue(t, time.Hour, 1)
	csr := newCSR(t)
	firstID := uuidNewStr()

	// 1 回目の使用を、確定させずに持っておく（consumeEnrollmentToken と同じ書き込み）。
	tx, err := f.db.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT 1 FROM agent_enrollment_tokens WHERE id = $1::uuid FOR UPDATE`, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent_enrollment_token_uses (token_id, pubkey_sha256, agent_id)
		VALUES ($1::uuid, $2, $3)`, tok.ID, csrKeySHA256(t, csr), firstID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE agent_enrollment_tokens SET use_count = use_count + 1 WHERE id = $1::uuid`, tok.ID); err != nil {
		t.Fatal(err)
	}

	type result struct {
		id  string
		err error
	}
	done := make(chan result, 1)
	go func() {
		id, err := f.sign(plain, csr)
		done <- result{id, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("the retry did not wait for the first use's lock (id=%q err=%v)", r.id, r.err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatalf("same-key retry after the first use committed: %v", r.err)
	}
	if r.id != firstID {
		t.Errorf("retry issued agent %q, want the first use's %q", r.id, firstID)
	}
}

func TestEnrollmentToken_ExpiredIsRefused(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	plain, tok := f.issue(t, time.Hour, 5)
	if _, err := f.db.Pool().Exec(ctx, `UPDATE agent_enrollment_tokens
		SET created_at = NOW() - INTERVAL '2 hours', expires_at = NOW() - INTERVAL '1 second'
		WHERE id = $1::uuid`, tok.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.VerifyEnrollmentToken(ctx, plain, ""); !errors.Is(err, store.ErrEnrollmentTokenExpired) {
		t.Errorf("verify: err = %v, want ErrEnrollmentTokenExpired", err)
	}
	if _, err := f.sign(plain, newCSR(t)); !errors.Is(err, store.ErrEnrollmentTokenExpired) {
		t.Errorf("sign: err = %v, want ErrEnrollmentTokenExpired", err)
	}
	if n := f.useCount(t, tok.ID); n != 0 {
		t.Errorf("use_count = %d, want 0", n)
	}
}

func TestEnrollmentToken_RevokedIsRefusedEvenForARetry(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	plain, tok := f.issue(t, time.Hour, 5)
	csr := newCSR(t)
	if _, err := f.sign(plain, csr); err != nil {
		t.Fatalf("enroll before revoking: %v", err)
	}
	found, err := f.s.RevokeEnrollmentToken(ctx, store.AuditActor{UserID: "test-operator"}, tok.ID)
	if err != nil || !found {
		t.Fatalf("revoke: found=%v err=%v", found, err)
	}
	if err := f.s.VerifyEnrollmentToken(ctx, plain, ""); !errors.Is(err, store.ErrEnrollmentTokenRevoked) {
		t.Errorf("verify: err = %v, want ErrEnrollmentTokenRevoked", err)
	}
	if _, err := f.sign(plain, newCSR(t)); !errors.Is(err, store.ErrEnrollmentTokenRevoked) {
		t.Errorf("sign by a new key: err = %v, want ErrEnrollmentTokenRevoked", err)
	}
	if _, err := f.sign(plain, csr); !errors.Is(err, store.ErrEnrollmentTokenRevoked) {
		t.Errorf("sign by the key that already used it: err = %v, want ErrEnrollmentTokenRevoked", err)
	}
	// 事前照合に鍵を渡しても（ingestion はそうする）、失効は再試行より先に効く。
	if err := f.s.VerifyEnrollmentToken(ctx, plain, csrKeySHA256(t, csr)); !errors.Is(err, store.ErrEnrollmentTokenRevoked) {
		t.Errorf("verify by the key that already used it: err = %v, want ErrEnrollmentTokenRevoked", err)
	}
	// 二度目の失効は何もしない（監査行も増やさない）。
	if found, err := f.s.RevokeEnrollmentToken(ctx, store.AuditActor{UserID: "test-operator"}, tok.ID); err != nil || !found {
		t.Errorf("second revoke: found=%v err=%v", found, err)
	}
	if found, _ := f.s.RevokeEnrollmentToken(ctx, store.AuditActor{}, uuidNewStr()); found {
		t.Error("revoking an unknown ID reported found")
	}
	if got := strings.Join(f.auditActions(t, tok.ID), ","); got != "enrollment_token_issue,enrollment_token_use,enrollment_token_revoke" {
		t.Errorf("audit rows = %q", got)
	}
	list, err := f.s.ListEnrollmentTokens(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range list {
		if l.ID == tok.ID {
			t.Error("a revoked token is listed as active")
		}
	}
}

func TestEnrollmentToken_UnknownTokenIsRefused(t *testing.T) {
	f := newEnrollFixture(t)
	unknown := store.EnrollmentTokenPrefix + "not-issued-" + uuidNewStr()
	if err := f.s.VerifyEnrollmentToken(context.Background(), unknown, ""); !errors.Is(err, store.ErrInvalidEnrollmentToken) {
		t.Errorf("verify: err = %v, want ErrInvalidEnrollmentToken", err)
	}
	if _, err := f.sign(unknown, newCSR(t)); !errors.Is(err, store.ErrInvalidEnrollmentToken) {
		t.Errorf("sign: err = %v, want ErrInvalidEnrollmentToken", err)
	}
}

// 最後の 1 回を同時に取り合っても、通るのは 1 つだけ。
func TestEnrollmentToken_LastUseRaceHasOneWinner(t *testing.T) {
	f := newEnrollFixture(t)
	plain, tok := f.issue(t, time.Hour, 1)
	const n = 8
	csrs := make([]string, n)
	for i := range csrs {
		csrs[i] = newCSR(t)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := f.sign(plain, csrs[i]); err == nil {
				mu.Lock()
				won++
				mu.Unlock()
			} else if !errors.Is(err, store.ErrEnrollmentTokenExhausted) {
				t.Errorf("racer %d: unexpected error %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	if won != 1 {
		t.Errorf("%d enrollments succeeded on a single-use token, want 1", won)
	}
	if c := f.useCount(t, tok.ID); c != 1 {
		t.Errorf("use_count = %d, want 1", c)
	}
}

func TestEnrollmentToken_IssueBounds(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		ttl     time.Duration
		maxUses int
	}{
		{"ttl over 30 days", 31 * 24 * time.Hour, 1},
		{"ttl under a minute", time.Second, 1},
		{"negative uses", time.Hour, -1},
		{"too many uses", time.Hour, store.MaxEnrollmentTokenMaxUses + 1},
	} {
		if _, _, err := f.s.IssueEnrollmentToken(ctx, store.AuditActor{}, c.name, c.ttl, c.maxUses); !errors.Is(err, store.ErrEnrollmentTokenParams) {
			t.Errorf("%s: err = %v, want ErrEnrollmentTokenParams", c.name, err)
		}
	}
}

func TestLegacyEnrollmentToken_Deadline(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	legacy := "legacy-" + uuidNewStr()

	// 期限を置いていなければ従来どおり通る（既存の配備を壊さない）。
	f.pinLegacy(t, legacy, nil)
	if err := f.s.VerifyEnrollmentToken(ctx, legacy, ""); err != nil {
		t.Fatalf("legacy without a deadline: %v", err)
	}
	future := time.Now().Add(time.Hour)
	if err := f.s.SetLegacyEnrollmentDeadline(ctx, store.AuditActor{UserID: "test-operator"}, &future); err != nil {
		t.Fatal(err)
	}
	if err := f.s.VerifyEnrollmentToken(ctx, legacy, ""); err != nil {
		t.Errorf("legacy before its deadline: %v", err)
	}
	past := time.Now().Add(-time.Second)
	if err := f.s.SetLegacyEnrollmentDeadline(ctx, store.AuditActor{UserID: "test-operator"}, &past); err != nil {
		t.Fatal(err)
	}
	if err := f.s.VerifyEnrollmentToken(ctx, legacy, ""); !errors.Is(err, store.ErrLegacyEnrollmentDisabled) {
		t.Errorf("legacy after its deadline: err = %v, want ErrLegacyEnrollmentDisabled", err)
	}
	if _, err := f.sign(legacy, newCSR(t)); !errors.Is(err, store.ErrLegacyEnrollmentDisabled) {
		t.Errorf("sign with legacy after its deadline: err = %v, want ErrLegacyEnrollmentDisabled", err)
	}
	// 一致しないトークンには「停止中」を教えない。
	if err := f.s.VerifyEnrollmentToken(ctx, "wrong-"+uuidNewStr(), ""); errors.Is(err, store.ErrLegacyEnrollmentDisabled) || !errors.Is(err, store.ErrInvalidEnrollmentToken) {
		t.Errorf("wrong token after the deadline: err = %v, want plain ErrInvalidEnrollmentToken", err)
	}
	// 作り直したら updated_at が進む（画面が「いつ作り直したか」を出す）。
	if _, err := f.db.Pool().Exec(ctx, `UPDATE settings SET updated_at = NOW() - INTERVAL '30 days'
		WHERE key = 'enrollment_token'`); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RotateLegacyEnrollmentToken(ctx, store.AuditActor{UserID: "test-operator"}, legacy); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.db.Pool().Exec(context.Background(),
			`DELETE FROM audit_logs WHERE action = 'enrollment_token_legacy_rotate' AND user_id = 'test-operator'`)
	})
	st, err := f.s.LegacyEnrollmentTokenState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.UpdatedAt == nil || time.Since(*st.UpdatedAt) > time.Minute {
		t.Errorf("updated_at = %v after rotating, want now", st.UpdatedAt)
	}
	if !st.Configured || st.Accepted || st.Until == nil {
		t.Errorf("state = %+v, want configured, not accepted, with a deadline", st)
	}
	// 日時として読めない値は「停止」と読む（期限を置こうとした誤記で開けない）。
	if _, err := f.db.Pool().Exec(ctx, `UPDATE settings SET value = 'tomorrow' WHERE key = 'enrollment_token_legacy_until'`); err != nil {
		t.Fatal(err)
	}
	if err := f.s.VerifyEnrollmentToken(ctx, legacy, ""); !errors.Is(err, store.ErrLegacyEnrollmentDisabled) {
		t.Errorf("unparseable deadline: err = %v, want ErrLegacyEnrollmentDisabled", err)
	}
	if st, err := f.s.LegacyEnrollmentTokenState(ctx); err != nil || st.Accepted {
		t.Errorf("unparseable deadline: state = %+v err = %v, want not accepted", st, err)
	}
}

// **既にいる端末を壊さない。** 証明書の更新（renew:）は登録トークンを見ない。
// 登録に使ったトークンを失効し、共通トークンも止めた後でも更新できる。
func TestEnrollmentToken_RenewalIgnoresEnrollmentTokens(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	plain, tok := f.issue(t, time.Hour, 1)
	agentID, err := f.sign(plain, newCSR(t))
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	t.Cleanup(func() {
		_, _ = f.db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, agentID)
	})
	if _, err := f.db.Pool().Exec(ctx, `INSERT INTO agents (id, hostname, os_type, status)
		VALUES ($1::uuid, 'renew-host', 'linux', 'online') ON CONFLICT (id) DO NOTHING`, agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.RevokeEnrollmentToken(ctx, store.AuditActor{UserID: "test-operator"}, tok.ID); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Second)
	f.pinLegacy(t, "legacy-"+uuidNewStr(), &past)

	renewal := "renewal-" + uuidNewStr()
	if err := f.s.SetRenewalToken(ctx, agentID, renewal, time.Hour); err != nil {
		t.Fatal(err)
	}
	_, _, gotID, err := f.s.SignCSRWithCA(ctx, f.caCert, f.caKey, "renew:"+renewal, uuidNewStr(), newCSR(t), store.RenewalProof{})
	if err != nil {
		t.Fatalf("renewal after revoking the enrollment token and stopping the legacy one: %v", err)
	}
	if gotID != agentID {
		t.Errorf("renewal returned agent %q, want %q", gotID, agentID)
	}
}

// 署名口がトークンを断った登録は、ingestion が押さえた ID の印を外す
// （ReleaseAgentCertClaim）。作った行は消し、前からあった行は印だけ戻す。
// 別の鍵の印・証明書が出た行には触らない。
func TestReleaseAgentCertClaim(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	pool := f.db.Pool()
	key := csrKeySHA256(t, newCSR(t))
	claim := func(t *testing.T) string {
		t.Helper()
		id := uuid.NewString()
		t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, id) })
		if ok, err := f.s.ClaimAgentCert(ctx, id, key, "h", "linux"); err != nil || !ok {
			t.Fatalf("ClaimAgentCert = %v, %v", ok, err)
		}
		return id
	}
	row := func(t *testing.T, id string) (exists bool, issued bool, pub *string) {
		t.Helper()
		var at *time.Time
		err := pool.QueryRow(ctx, `SELECT cert_issued_at, cert_pubkey_sha256 FROM agents WHERE id = $1::uuid`, id).Scan(&at, &pub)
		if err != nil {
			return false, false, nil
		}
		return true, at != nil, pub
	}

	t.Run("row this claim created is deleted", func(t *testing.T) {
		id := claim(t)
		if err := f.s.ReleaseAgentCertClaim(ctx, id, key, true); err != nil {
			t.Fatal(err)
		}
		if exists, _, _ := row(t, id); exists {
			t.Error("the row created by the refused enrollment is still there")
		}
	})
	t.Run("row that heartbeated keeps living, without the claim", func(t *testing.T) {
		id := claim(t)
		_, _ = pool.Exec(ctx, `UPDATE agents SET last_seen = NOW() WHERE id = $1::uuid`, id)
		if err := f.s.ReleaseAgentCertClaim(ctx, id, key, true); err != nil {
			t.Fatal(err)
		}
		exists, issued, pub := row(t, id)
		if !exists || issued || pub != nil {
			t.Errorf("exists=%v issued=%v pub=%v, want the row kept with the claim cleared", exists, issued, pub)
		}
	})
	t.Run("pre-existing row only loses the claim", func(t *testing.T) {
		id := claim(t)
		if err := f.s.ReleaseAgentCertClaim(ctx, id, key, false); err != nil {
			t.Fatal(err)
		}
		exists, issued, pub := row(t, id)
		if !exists || issued || pub != nil {
			t.Errorf("exists=%v issued=%v pub=%v, want the row kept with the claim cleared", exists, issued, pub)
		}
	})
	t.Run("another key's claim is left alone", func(t *testing.T) {
		id := claim(t)
		other := csrKeySHA256(t, newCSR(t))
		if err := f.s.ReleaseAgentCertClaim(ctx, id, other, true); err != nil {
			t.Fatal(err)
		}
		if exists, issued, pub := row(t, id); !exists || !issued || pub == nil || *pub != key {
			t.Errorf("exists=%v issued=%v, want the other key's claim untouched", exists, issued)
		}
	})
	t.Run("a row with a certificate is left alone", func(t *testing.T) {
		id := claim(t)
		_, _ = pool.Exec(ctx, `UPDATE agents SET cert_not_after = NOW() + interval '1 day' WHERE id = $1::uuid`, id)
		for _, isNew := range []bool{true, false} {
			if err := f.s.ReleaseAgentCertClaim(ctx, id, key, isNew); err != nil {
				t.Fatal(err)
			}
		}
		if exists, issued, _ := row(t, id); !exists || !issued {
			t.Errorf("exists=%v issued=%v, want a certified row untouched", exists, issued)
		}
	})
}

// EnrollmentTokenAgentFor は、同じ鍵の再試行が使う 1 回目の端末を引く
// （Free の台数の上限が、再試行を「もう 1 台」と数えないため。#2516）。
func TestEnrollmentTokenAgentFor_ReturnsTheFirstEnrollment(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	plain, _ := f.issue(t, time.Hour, 1)

	csr := newCSR(t)
	key := csrKeySHA256(t, csr)
	if got, err := store.EnrollmentTokenAgentFor(ctx, f.db.Pool(), plain, key); err != nil || got != "" {
		t.Fatalf("使う前から端末がある: %q, %v", got, err)
	}
	firstID, err := f.sign(plain, csr)
	if err != nil {
		t.Fatalf("first enrollment: %v", err)
	}
	if got, err := store.EnrollmentTokenAgentFor(ctx, f.db.Pool(), plain, key); err != nil || got != firstID {
		t.Errorf("同じ鍵: got %q, %v; want %q", got, err, firstID)
	}
	// 引いた ID は、実際に再試行が受け取る ID と同じ。
	if retryID, err := f.sign(plain, csr); err != nil || retryID != firstID {
		t.Errorf("再試行が別の ID（%q, %v）。引いた %q と食い違う", retryID, err, firstID)
	}
	// 別の鍵・知らないトークン・共通トークンの形では引かない。
	if got, _ := store.EnrollmentTokenAgentFor(ctx, f.db.Pool(), plain, strings.Repeat("ab", 32)); got != "" {
		t.Errorf("別の鍵で 1 回目の端末を引いた: %q", got)
	}
	if got, _ := store.EnrollmentTokenAgentFor(ctx, f.db.Pool(), store.EnrollmentTokenPrefix+"unknown", key); got != "" {
		t.Errorf("知らないトークンで端末を引いた: %q", got)
	}
	if got, _ := store.EnrollmentTokenAgentFor(ctx, f.db.Pool(), "legacy-shared-token", key); got != "" {
		t.Errorf("共通トークンで端末を引いた: %q", got)
	}
}

// AgentIDClaimableByKey は ClaimAgentCert と同じ答えを返す（Free の台数の
// 上限が「取り直しか」を決めるのに使う。#2516）。4 つの状態それぞれで、
// 読むだけの答えと、実際に取りに行った結果を突き合わせる。
//
// ★「発行済みだが鍵の記録が無い」行（migration 493 が古い端末に作る）を
// 入れておくこと。鍵の記録だけを見る判定は、ここで食い違う。
func TestAgentIDClaimableByKey_AgreesWithClaimAgentCert(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := store.WithSystemAccess(context.Background())
	keyA, keyB := strings.Repeat("a1", 32), strings.Repeat("b2", 32)

	seed := func(issued bool, pin string) string {
		t.Helper()
		id := uuidNewStr()
		t.Cleanup(func() {
			_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, id)
		})
		var issuedAt any
		if issued {
			issuedAt = time.Now()
		}
		var p any
		if pin != "" {
			p = pin
		}
		if _, err := db.Pool().Exec(ctx, `
			INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at, cert_issued_at, cert_pubkey_sha256)
			VALUES ($1::uuid, 'claimable-'||$1, 'linux', 'online', NOW(), NOW(), $2, $3)`, id, issuedAt, p); err != nil {
			t.Fatalf("seed: %v", err)
		}
		return id
	}
	for _, c := range []struct {
		name   string
		id     func() string
		key    string
		expect bool
	}{
		{"行が無い", uuidNewStr, keyA, false},
		{"未発行", func() string { return seed(false, "") }, keyB, true},
		{"発行済み・同じ鍵", func() string { return seed(true, keyA) }, keyA, true},
		{"発行済み・別の鍵", func() string { return seed(true, keyA) }, keyB, false},
		{"発行済み・鍵の記録なし（493 の古い行）", func() string { return seed(true, "") }, keyB, false},
	} {
		id := c.id()
		got, err := store.AgentIDClaimableByKey(ctx, db.Pool(), id, c.key)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.expect {
			t.Errorf("%s: AgentIDClaimableByKey = %v, want %v", c.name, got, c.expect)
		}
		if c.name == "行が無い" {
			continue // 行が無ければ ClaimAgentCert は新しく作る（取り直しではない）
		}
		claimed, err := s.ClaimAgentCert(ctx, id, c.key, "claimable", "linux")
		if err != nil {
			t.Fatalf("%s: ClaimAgentCert: %v", c.name, err)
		}
		if claimed != got {
			t.Errorf("%s: 読むだけの答え %v と、実際に取りに行った結果 %v が食い違います", c.name, got, claimed)
		}
	}
}

// 展開ウィザードの「接続を確認」（見直し B4）。このトークンで署名した端末だけが
// 返り、別のトークン・既に居る端末は混ざらない。未使用なら空、知らない ID は
// found=false。
func TestEnrollmentTokenAgents_ListsOnlyThisTokensEndpoints(t *testing.T) {
	f := newEnrollFixture(t)
	ctx := context.Background()
	plain, tok := f.issue(t, time.Hour, 1)
	_, other := f.issue(t, time.Hour, 1)

	// 既に居る端末（どのトークンにも結ばれていない）。
	existing := uuidNewStr()
	if _, err := f.db.Pool().Exec(ctx, `
		INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at)
		VALUES ($1::uuid, 'already-here', 'linux', 'online', NOW(), NOW())`, existing); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, existing)
	})

	found, agents, err := f.s.EnrollmentTokenAgents(ctx, tok.ID)
	if err != nil || !found || len(agents) != 0 {
		t.Fatalf("unused token: found=%v agents=%v err=%v, want found and empty", found, agents, err)
	}

	id, err := f.sign(plain, newCSR(t))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	t.Cleanup(func() { _, _ = f.db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id::text = $1`, id) })

	found, agents, err = f.s.EnrollmentTokenAgents(ctx, tok.ID)
	if err != nil || !found || len(agents) != 1 || agents[0].AgentID != id {
		t.Fatalf("after one enrollment: found=%v agents=%+v err=%v, want only %s", found, agents, err, id)
	}
	if _, agents, _ := f.s.EnrollmentTokenAgents(ctx, other.ID); len(agents) != 0 {
		t.Errorf("another token lists %d endpoints, want 0", len(agents))
	}
	if found, _, err := f.s.EnrollmentTokenAgents(ctx, uuid.NewString()); err != nil || found {
		t.Errorf("unknown token: found=%v err=%v, want not found", found, err)
	}
}
