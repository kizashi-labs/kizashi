package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/casigner"
	"github.com/edr-platform/server/internal/ingestion"
	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/store"
)

// 登録と更新が、CA の鍵を持たない ingestion で端から端まで通ること。
//
// 本物の組み立てで回す: 実 DB の store、api と同じ配線の署名口
// （casigner.StoreSigner / StoreCALoader、CA ファイルは一時ディレクトリ）、
// cmd/ingestion の adapter と ingestionTLSConfig、ingestion.Server の
// ListenAndServe（インターセプタ込み）、端末と同じ「ca.crt だけを信頼する」
// TLS クライアント。ingestion 側には CA_KEY_FILE も鍵のファイルも渡さない。
//
// TEST_DATABASE_URL と NATS_URL が無ければ skip する —— **skip は合格ではない。**
// PR にはこの 2 つを与えて回した結果を書くこと。
func TestEnrollAndRenewThroughTheSigner(t *testing.T) {
	dbURL, natsURL := os.Getenv("TEST_DATABASE_URL"), os.Getenv("NATS_URL")
	if dbURL == "" || natsURL == "" {
		t.Skip("TEST_DATABASE_URL / NATS_URL not set - skipping the enroll/renew integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	db, err := store.Connect(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect test DB: %v", err)
	}
	t.Cleanup(db.Close)
	nc, err := nats.Connect(natsURL)
	if err != nil {
		t.Fatalf("connect NATS: %v", err)
	}
	t.Cleanup(nc.Close)
	as := store.NewAgentStore(db)

	// 登録トークン（終わったら元に戻す）。
	enrollToken := "signer-it-" + uuid.NewString()
	var prev *string
	_ = db.Pool().QueryRow(ctx, `SELECT value FROM settings WHERE key = 'enrollment_token'`).Scan(&prev)
	t.Cleanup(func() {
		if prev == nil {
			_, _ = db.Pool().Exec(context.Background(), `DELETE FROM settings WHERE key = 'enrollment_token'`)
			return
		}
		_, _ = db.Pool().Exec(context.Background(), `UPDATE settings SET value = $1 WHERE key = 'enrollment_token'`, *prev)
	})
	if _, err := db.Pool().Exec(ctx, `INSERT INTO settings (key, value) VALUES ('enrollment_token', $1)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, enrollToken); err != nil {
		t.Fatalf("set enrollment token: %v", err)
	}

	// ─── api 側: CA ファイルと署名口 ─────────────────────────
	caDir := t.TempDir()
	caCert, caCrtPath, caKeyPath := writeTestCAFiles(t, caDir)
	const sharedSecret = "integration-shared-secret-0123456789abcdef"
	signerSrv, err := casigner.NewServer(sharedSecret,
		casigner.StoreSigner(as, caCrtPath, caKeyPath),
		casigner.StoreCALoader(caCrtPath, caKeyPath),
		[]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(signerSrv.Handler())
	t.Cleanup(hs.Close)

	// ─── ingestion 側: 鍵に届く設定は何も無い ─────────────────
	t.Setenv("CA_KEY_FILE", "")
	t.Setenv("CA_CERT_FILE", "")
	t.Setenv("TLS_CERT_FILE", "")
	t.Setenv("TLS_KEY_FILE", "")
	t.Setenv("INGESTION_TLS_HOSTS", "127.0.0.1")
	client := casigner.NewClient(hs.URL, func() (string, error) { return sharedSecret, nil })
	tlsCfg, err := ingestionTLSConfig(ctx, client)
	if err != nil {
		t.Fatalf("ingestionTLSConfig: %v", err)
	}
	// ingestion は**専用の最小権限ロール edr_ingest** で繋ぐ（migration 560）。
	// api がするのと同じくパスワードを付け、ingestion の本物の接続経路
	// （ingestionDatabaseURL）で繋ぐ。以下の登録・ハートビート・イベント・更新は
	// すべてこのロールで通る —— grant の足し忘れは 42501 でここに出る。
	ingestDB := connectAsIngestRole(t, ctx, db, dbURL)
	ingestAS := store.NewAgentStore(ingestDB)
	srv := ingestion.NewServer(&agentStoreAdapter{AgentStore: ingestAS, signer: client}, ingestDB.Pool(), nc,
		ingestion.NewInMemoryCommandDispatcher(), credentials.NewTLS(tlsCfg))
	srv.SetRequireClientCert(true)
	addr := freeAddr(t)
	srvCtx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe(srvCtx, addr) }()
	// ListenAndServe は goroutine の中で Listen する。待たずに RPC を出すと、
	// Listen より先に着いた回だけ connection refused で落ちていた（#1471 の CI）。
	waitListening(t, addr, serveErr)

	agentID := uuid.NewString()
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, agentID)
	})

	// ─── 1) 登録: 証明書を持たない端末が、ca.crt だけでサーバを検証して繋ぐ ───
	key1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := dialAgent(t, addr, caCert, nil)
	resp, err := c.Enroll(withAgentID(ctx, agentID), &v1.EnrollRequest{
		EnrollmentToken: enrollToken, Hostname: "signer-it", OsType: "linux", AgentVersion: "1.2.3", Csr: csrPEM(t, key1),
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.GetAgentId() != agentID {
		t.Fatalf("agent_id = %q, want the named %q", resp.GetAgentId(), agentID)
	}
	cert1 := checkAgentCert(t, resp.GetSignedCert(), caCert, agentID, &key1.PublicKey)

	// ─── 2) 同じ ID を別の鍵で取りに来ても、その ID の証明書は出ない ───
	keyX, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	resp, err = c.Enroll(withAgentID(ctx, agentID), &v1.EnrollRequest{
		EnrollmentToken: enrollToken, Hostname: "impostor", OsType: "linux", Csr: csrPEM(t, keyX),
	})
	if err == nil {
		t.Cleanup(func() {
			_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, resp.GetAgentId())
		})
		if resp.GetAgentId() == agentID {
			t.Fatal("another key got a certificate for an already-issued agent ID")
		}
	}
	// 署名口そのものも、ingestion を通さない依頼を DB で断る（ingestion が
	// 乗っ取られて ID の確保を飛ばしても、既存の端末の証明書は出ない）。
	if _, _, _, err := client.SignAgentCSR(ctx, enrollToken, agentID, csrPEM(t, keyX), store.RenewalProof{}); !errors.Is(err, store.ErrAgentKeyMismatch) {
		t.Fatalf("direct signer request for an issued ID with another key: err = %v, want ErrAgentKeyMismatch", err)
	}

	// ─── 2b) ハートビートとイベント（edr_ingest で agents を更新し、events に入れる） ───
	own1 := tls.Certificate{Certificate: [][]byte{cert1.Raw}, PrivateKey: key1}
	ca1 := dialAgent(t, addr, caCert, &own1)
	if _, err := ca1.Heartbeat(ctx, &v1.HeartbeatRequest{
		AgentId: agentID, Hostname: "signer-it", AgentVersion: "1.2.3", OsVersion: "6.1.0", IpAddresses: []string{"10.0.0.7"},
	}); err != nil {
		t.Fatalf("Heartbeat as edr_ingest: %v", err)
	}
	// RPC が成功しても、DB の更新が権限で落ちていることがある（ハートビートは
	// 失敗を WARN にして成功を返す）。中身が入ったことを DB で確かめる。
	var ips []string
	if err := db.Pool().QueryRow(store.WithSystemAccess(ctx),
		`SELECT COALESCE(array_agg(host(ip)), '{}') FROM agents, unnest(ip_addresses) AS ip WHERE id = $1::uuid`, agentID).
		Scan(&ips); err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "10.0.0.7" {
		t.Fatalf("ハートビートの内容が agents に入っていない（ip_addresses=%v）。edr_ingest の UPDATE の権限が足りない疑い（ingestion のログの「ハートビート更新失敗」）", ips)
	}
	closeStream := sendOneEventBatch(t, ctx, ca1)
	waitForEvents(t, ctx, db, agentID)
	closeStream()

	// ─── 2c) edr_ingest では、署名口を騙すための書き込みも読み取りもできない ───
	refusedForIngestRole(t, ctx, ingestDB, agentID)

	// ─── 2d) edr_ingest で Free の台数の上限を読める（migration 605） ───
	// 読めないと CheckFreeAgentSeat は 42501 を返し、Enroll は fail-open で
	// 通す —— 上限が所有者の接続でだけ効いて、本番では効かない形になる
	// （#2516 のレビュー指摘）。プランが何であれ license_info は読むので、
	// ここでエラーが無いことが「読める」の確認になる。
	if err := license.CheckFreeAgentSeat(store.WithSystemAccess(ctx), ingestDB.Pool(), agentID); err != nil {
		t.Fatalf("edr_ingest で Free の上限を確かめられません（license_info の権限が足りない疑い）: %v", err)
	}

	// ─── 3) 更新: いまの証明書を提示し、新しい鍵で同じ ID の証明書を受け取る ───
	renewalToken := uuid.NewString()
	if err := as.SetRenewalToken(ctx, agentID, renewalToken, time.Hour); err != nil {
		t.Fatalf("SetRenewalToken: %v", err)
	}
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	own := tls.Certificate{Certificate: [][]byte{cert1.Raw}, PrivateKey: key1}
	cr := dialAgent(t, addr, caCert, &own)
	resp, err = cr.Enroll(ctx, &v1.EnrollRequest{
		// 本物の端末（agent の RenewCertificate）と同じく、hostname と CSR だけ。
		// 以前この試験は OsType を付けて送っていたので、実機で必ず起きる
		// 23514（agents_os_type_check）を見逃していた（2026-10-14 実測）。
		EnrollmentToken: "renew:" + renewalToken, Hostname: "signer-it", Csr: csrPEM(t, key2),
	})
	if err != nil {
		t.Fatalf("renewal Enroll: %v", err)
	}
	if resp.GetAgentId() != agentID {
		t.Fatalf("renewal changed the agent ID: %q -> %q", agentID, resp.GetAgentId())
	}
	checkAgentCert(t, resp.GetSignedCert(), caCert, agentID, &key2.PublicKey)
	// 申告の無い項目を空で上書きしていないこと（登録時の値が残る）。
	var osType, agentVersion string
	if err := db.Pool().QueryRow(ctx, `SELECT os_type, COALESCE(agent_version, '') FROM agents WHERE id = $1::uuid`, agentID).
		Scan(&osType, &agentVersion); err != nil {
		t.Fatal(err)
	}
	if osType != "linux" || agentVersion != "1.2.3" {
		t.Errorf("after renewal os_type=%q agent_version=%q, want the enrolled linux / 1.2.3", osType, agentVersion)
	}

	// ─── 3b) 所持証明（docs/design/証明書更新の所持証明.md） ───
	// 署名口が、端末のいまの鍵による署名を確かめる。ingestion は端末の証明書も
	// 更新トークンも見られるが、鍵は持たないので、偽の証明は作れない。
	cert2 := parseCertPEM(t, resp.GetSignedCert())
	cert2PEM := resp.GetSignedCert()
	own2 := tls.Certificate{Certificate: [][]byte{cert2.Raw}, PrivateKey: key2}
	cr2 := dialAgent(t, addr, caCert, &own2)

	// 偽の証明（被害端末の証明書＋攻撃者の鍵の署名）は断る。トークンは消費しない。
	token2 := uuid.NewString()
	if err := as.SetRenewalToken(ctx, agentID, token2, time.Hour); err != nil {
		t.Fatalf("SetRenewalToken: %v", err)
	}
	attacker, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key4, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr4 := csrPEM(t, key4)
	_, err = cr2.Enroll(ctx, &v1.EnrollRequest{
		EnrollmentToken: "renew:" + token2, Hostname: "signer-it", Csr: csr4,
		RenewalCert: cert2PEM, RenewalProof: renewalProofFor(t, attacker, agentID, token2, csr4),
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("偽の所持証明: err = %v, want PermissionDenied", err)
	}
	if !renewalTokenStillThere(t, ctx, db, agentID, token2) {
		t.Fatal("偽の所持証明でトークンが消費された。正規の端末の更新まで潰せてしまう")
	}

	// 正しい証明つきの更新は通り、端末に印が立つ。
	resp, err = cr2.Enroll(ctx, &v1.EnrollRequest{
		EnrollmentToken: "renew:" + token2, Hostname: "signer-it", Csr: csr4,
		RenewalCert: cert2PEM, RenewalProof: renewalProofFor(t, key2, agentID, token2, csr4),
	})
	if err != nil {
		t.Fatalf("所持証明つきの更新: %v", err)
	}
	checkAgentCert(t, resp.GetSignedCert(), caCert, agentID, &key4.PublicKey)
	var ratcheted bool
	if err := db.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM agent_renewal_proof_required WHERE agent_id = $1::uuid)`, agentID).Scan(&ratcheted); err != nil {
		t.Fatal(err)
	}
	if !ratcheted {
		t.Fatal("所持証明つきで更新したのに、印（agent_renewal_proof_required）が立っていない")
	}

	// 印が立った端末は、所持証明の無い更新を断られる（古い経路に戻せない）。
	cert4 := parseCertPEM(t, resp.GetSignedCert())
	own4 := tls.Certificate{Certificate: [][]byte{cert4.Raw}, PrivateKey: key4}
	cr4 := dialAgent(t, addr, caCert, &own4)
	token3 := uuid.NewString()
	if err := as.SetRenewalToken(ctx, agentID, token3, time.Hour); err != nil {
		t.Fatalf("SetRenewalToken: %v", err)
	}
	key5, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err = cr4.Enroll(ctx, &v1.EnrollRequest{
		EnrollmentToken: "renew:" + token3, Hostname: "signer-it", Csr: csrPEM(t, key5),
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("印のある端末の所持証明なしの更新: err = %v, want PermissionDenied", err)
	}
	if !renewalTokenStillThere(t, ctx, db, agentID, token3) {
		t.Fatal("断った更新でトークンが消費された")
	}

	// ★乗っ取られた ingestion が印を外そうとする（#2094 の Codex の指摘）。edr_ingest は
	// agents の行を消して同じ ID で入れ直せる（migration 560 の DELETE と INSERT）。印を
	// agents の列に置いていたら、ここで既定値に戻っていた。入れ直した行には更新
	// スケジューラが新しいトークンを出し、ingestion はそれを読めるので、署名口に
	// 所持証明なしで直接頼む —— 断られなければならない。
	sysCtx := store.WithSystemAccess(ctx)
	if _, err := ingestDB.Pool().Exec(sysCtx, `DELETE FROM agents WHERE id = $1::uuid`, agentID); err != nil {
		t.Fatalf("edr_ingest で端末の行を消す（560 が許している）: %v", err)
	}
	if _, err := ingestDB.Pool().Exec(sysCtx,
		`INSERT INTO agents (id, hostname, os_type, status, cert_issued_at) VALUES ($1::uuid, 'signer-it', 'linux', 'online', now())`, agentID); err != nil {
		t.Fatalf("edr_ingest で同じ ID の行を入れ直す（560 が許している）: %v", err)
	}
	token4 := uuid.NewString()
	if err := as.SetRenewalToken(ctx, agentID, token4, time.Hour); err != nil {
		t.Fatalf("SetRenewalToken: %v", err)
	}
	keyEvil, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, _, _, err := client.SignAgentCSR(ctx, "renew:"+token4, agentID, csrPEM(t, keyEvil), store.RenewalProof{}); !errors.Is(err, store.ErrInvalidEnrollmentToken) {
		t.Fatalf("行を入れ直した後の、所持証明の無い更新を署名口が断らなかった（err=%v）。印が行と一緒に消えている", err)
	}
	if !renewalTokenStillThere(t, ctx, db, agentID, token4) {
		t.Fatal("断った更新でトークンが消費された")
	}

	// ─── 4) 署名口に届かないときは Unavailable（端末はトークンを捨てない） ───
	hs.Close()
	key3, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err = c.Enroll(withAgentID(ctx, uuid.NewString()), &v1.EnrollRequest{
		EnrollmentToken: enrollToken, Hostname: "signer-down", OsType: "linux", Csr: csrPEM(t, key3),
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("signer down: err = %v, want Unavailable", err)
	}
}

func writeTestCAFiles(t *testing.T, dir string) (*x509.Certificate, string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "signer-it CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	crt, k := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if err := os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, crt, k
}

func csrPEM(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "signer-it", Organization: []string{"EDR Agent"}},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// checkAgentCert: CN is the agent ID, clientAuth only, chains to the CA, and
// certifies the key the agent generated.
func checkAgentCert(t *testing.T, p string, ca *x509.Certificate, agentID string, pub *ecdsa.PublicKey) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(p))
	if b == nil {
		t.Fatal("signed certificate is not PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject.CommonName != agentID {
		t.Errorf("CN = %q, want %q", c.Subject.CommonName, agentID)
	}
	if c.IsCA || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("IsCA=%v EKU=%v, want clientAuth only", c.IsCA, c.ExtKeyUsage)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := c.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("does not chain to the agent CA: %v", err)
	}
	if got, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || !got.Equal(pub) {
		t.Error("the certificate is not for the agent's key")
	}
	return c
}

func dialAgent(t *testing.T, addr string, ca *x509.Certificate, own *tls.Certificate) v1.IngestionServiceClient {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if own != nil {
		cfg.Certificates = []tls.Certificate{*own}
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return v1.NewIngestionServiceClient(conn)
}

func withAgentID(ctx context.Context, id string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "x-agent-id", id)
}

// waitListening は addr が接続を受けるまで待つ。サーバが先に終わった
// （Listen に失敗した）ならその理由で止める。
func waitListening(t *testing.T, addr string, serveErr <-chan error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-serveErr:
			t.Fatalf("ingestion server が待ち受ける前に終わった: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ingestion server が 5 秒以内に %s で待ち受けを始めない: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func parseCertPEM(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(p))
	if b == nil {
		t.Fatalf("証明書が PEM ではない: %q", p)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// renewalProofFor is what the agent does on a renewal: sign
// store.RenewalProofMessage with its current key.
func renewalProofFor(t *testing.T, key *ecdsa.PrivateKey, agentID, token, csr string) []byte {
	t.Helper()
	b, _ := pem.Decode([]byte(csr))
	if b == nil {
		t.Fatal("CSR が PEM ではない")
	}
	digest := sha256.Sum256(store.RenewalProofMessage(agentID, token, b.Bytes))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func renewalTokenStillThere(t *testing.T, ctx context.Context, db *store.DB, agentID, token string) bool {
	t.Helper()
	var n int
	if err := db.Pool().QueryRow(ctx,
		`SELECT count(*) FROM agents WHERE id = $1::uuid AND cert_renewal_token = $2`, agentID, token).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}
