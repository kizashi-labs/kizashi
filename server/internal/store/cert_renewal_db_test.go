package store_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// 証明書の更新で、端末の身元が変わらないこと。
//
// **mTLS では端末の身元は証明書の CN で決まります**
// (`ingestion.extractAgentIDFromCert`)。更新のたびに採番し直すと、同じ端末が
// 別の端末として登録され、アラートとイベントの履歴が古い行に取り残されます
// —— この repo で既に一度起きた「1 台が 2 行に見える」事故 (#1187) と同じ形です。
//
// 以前の実装は `Enroll` が採番したばかりの新しい ID で更新トークンを引いて
// いました。**その ID の行は存在しないので 0 行更新**になり、
// 証明書の更新は構造上一度も成功しませんでした（更新スケジューラは
// 既存の行にトークンを保存して端末へ通知するので、外形は動いて見えます）。

// signCSRTestEnv は CA を一時ディレクトリに作り、SignCSR が読む環境変数を
// そこへ向ける。**本物の CA には触らない。**
func signCSRTestEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          bigOne(),
		Subject:               pkix.Name{CommonName: "test-ca", Organization: []string{"EDR Test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath := dir + "/ca.crt"
	keyPath := dir + "/ca.key"
	writeFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeFile(t, keyPath, pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(caKey),
	}))
	t.Setenv("CA_CERT_FILE", certPath)
	t.Setenv("CA_KEY_FILE", keyPath)
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func bigOne() *big.Int { return big.NewInt(1) }

// makeCSR は端末が送るのと同じ形の CSR を作る。CN は hostname（製品と同じ）。
func makeCSR(t *testing.T, cn string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn, Organization: []string{"EDR Agent"}},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func certCN(t *testing.T, certPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("署名された証明書を PEM として読めません")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.Subject.CommonName
}

func TestRenewalKeepsTheAgentID(t *testing.T) {
	db := covTestDB(t)
	signCSRTestEnv(t)
	ctx := context.Background()
	as := store.NewAgentStore(db)

	const existingID = "9f9f9f9f-1111-2222-3333-444444444444"
	const token = "renewal-token-for-the-existing-agent"

	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO agents (id, hostname, os_type, status)
		VALUES ($1::uuid, 'renew-probe', 'linux', 'online')
		ON CONFLICT (id) DO NOTHING`, existingID); err != nil {
		t.Fatalf("seed: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(ctx, "DELETE FROM agents WHERE id=$1::uuid", existingID)
	})

	if err := as.SetRenewalToken(ctx, existingID, token, time.Hour); err != nil {
		t.Fatalf("SetRenewalToken: %v", err)
	}

	// `Enroll` は必ず新しい ID を採番して渡す。更新ではそれを使ってはいけない。
	const proposed = "00000000-dead-dead-dead-000000000000"
	cert, _, agentID, err := as.SignCSR(ctx, "renew:"+token, proposed, makeCSR(t, "renew-probe"), store.RenewalProof{})
	if err != nil {
		t.Fatalf("更新が失敗しました（この修正の前は必ずここで落ちます）: %v", err)
	}
	if agentID != existingID {
		t.Errorf("agentID = %q, want %q（既存の ID が返るべき）", agentID, existingID)
	}
	if cn := certCN(t, cert); cn != existingID {
		t.Errorf("証明書の CN = %q, want %q。**CN が身元なので、ここがずれると別端末になります**", cn, existingID)
	}

	// 一度限り: 同じトークンは二度使えない。
	if _, _, _, err := as.SignCSR(ctx, "renew:"+token, proposed, makeCSR(t, "renew-probe"), store.RenewalProof{}); err == nil {
		t.Error("同じ更新トークンが二度通りました（一度限りであるべき）")
	}
}

func TestExpiredRenewalTokenIsRefused(t *testing.T) {
	db := covTestDB(t)
	signCSRTestEnv(t)
	ctx := context.Background()
	as := store.NewAgentStore(db)

	const existingID = "9f9f9f9f-5555-6666-7777-888888888888"
	const token = "expired-renewal-token"

	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO agents (id, hostname, os_type, status)
		VALUES ($1::uuid, 'renew-expired', 'linux', 'online')
		ON CONFLICT (id) DO NOTHING`, existingID); err != nil {
		t.Fatalf("seed: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(ctx, "DELETE FROM agents WHERE id=$1::uuid", existingID)
	})

	// 期限切れのトークンを直接置く。
	if _, err := db.Pool().Exec(ctx, `
		UPDATE agents SET cert_renewal_token=$2, cert_renewal_expires=NOW() - INTERVAL '1 minute'
		WHERE id=$1::uuid`, existingID, token); err != nil {
		t.Fatalf("seed token: %v", err)
	}

	_, _, _, err := as.SignCSR(ctx, "renew:"+token, "00000000-dead-dead-dead-000000000001", makeCSR(t, "renew-expired"), store.RenewalProof{})
	if err == nil {
		t.Fatal("期限切れの更新トークンが通りました")
	}
	if !strings.Contains(err.Error(), "無効または期限切れ") {
		t.Errorf("err = %v, want 期限切れであることが分かる文言", err)
	}
}

func TestUnknownRenewalTokenIsRefused(t *testing.T) {
	db := covTestDB(t)
	signCSRTestEnv(t)
	ctx := context.Background()
	as := store.NewAgentStore(db)

	_, _, _, err := as.SignCSR(ctx, "renew:no-such-token", "00000000-dead-dead-dead-000000000002", makeCSR(t, "nobody"), store.RenewalProof{})
	if err == nil {
		t.Fatal("存在しない更新トークンが通りました")
	}
}
