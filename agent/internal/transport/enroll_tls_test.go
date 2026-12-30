package transport

// 取り込み口を TLS にしたときの、登録と証明書更新。
//
// サーバ (server/internal/ingestion/client_auth.go) は、握手ではクライアント
// 証明書を任意にし、Enroll だけを証明書なしで受けます。ただし証明書の更新
// (renew: トークン) には、いま使っている証明書の提示と、その CN が更新トークンの
// 持ち主であることを求めます (renewalCertCN)。
//
// 以前の端末は、更新でも手持ちの証明書を積まずに Enroll を呼んでいました
// (tls.Config{RootCAs, MinVersion} だけ)。TLS を有効にした時点で、
// **証明書の更新は一度も通らない**形です。ここではサーバと同じ規則の
// 偽サーバを立て、実際の RenewCertificate を通して確かめます。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/config"
	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const enrollTestAgentID = "7c0e4b1a-2d3f-4a5b-8c6d-9e0f1a2b3c4d"

type enrollPKI struct {
	dir                 string
	caFile              string
	caPool              *x509.CertPool
	server              tls.Certificate
	agentCert, agentKey string // 端末がいま使っている証明書 (CN = enrollTestAgentID)
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newEnrollPKI(t *testing.T) *enrollPKI {
	t.Helper()
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "enroll-test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	issue := func(serial int64, cn string, server bool) ([]byte, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der, key
	}

	p := &enrollPKI{dir: dir, caPool: pool,
		caFile:    filepath.Join(dir, "ca.crt"),
		agentCert: filepath.Join(dir, "agent.crt"),
		agentKey:  filepath.Join(dir, "agent.key"),
	}
	writePEM(t, p.caFile, "CERTIFICATE", caDER)

	srvDER, srvKey := issue(2, "ingestion", true)
	p.server = tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	agDER, agKey := issue(3, enrollTestAgentID, false)
	writePEM(t, p.agentCert, "CERTIFICATE", agDER)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(agKey)
	writePEM(t, p.agentKey, "PRIVATE KEY", keyDER)
	return p
}

// fakeIngestion はサーバと同じ規則で Enroll を受ける。
type fakeIngestion struct {
	v1.UnimplementedIngestionServiceServer
	mu     sync.Mutex
	certCN []string // Enroll ごとに、検証済みの証明書の CN（無ければ ""）
	// proofErr: 更新ごとに、所持証明をサーバ（署名口）と同じ規則で確かめた結果。
	// nil なら通った。
	proofErr []error
	caPool   *x509.CertPool
}

const renewedCertPEM = "-----RENEWED-CERT-----"

func (f *fakeIngestion) Enroll(ctx context.Context, req *v1.EnrollRequest) (*v1.EnrollResponse, error) {
	cn := ""
	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok && len(info.State.VerifiedChains) > 0 {
			cn = info.State.VerifiedChains[0][0].Subject.CommonName
		}
	}
	f.mu.Lock()
	f.certCN = append(f.certCN, cn)
	f.mu.Unlock()

	if strings.HasPrefix(req.GetEnrollmentToken(), "renew:") {
		if cn == "" {
			return nil, status.Error(codes.Unauthenticated, "certificate renewal requires presenting the current client certificate")
		}
		if cn != enrollTestAgentID {
			return nil, status.Error(codes.PermissionDenied, "renewal token does not belong to this agent")
		}
		perr := verifyProofLikeTheSigner(f.caPool, cn, strings.TrimPrefix(req.GetEnrollmentToken(), "renew:"), req)
		f.mu.Lock()
		f.proofErr = append(f.proofErr, perr)
		f.mu.Unlock()
		return &v1.EnrollResponse{AgentId: cn, SignedCert: renewedCertPEM}, nil
	}
	return &v1.EnrollResponse{AgentId: enrollTestAgentID, SignedCert: "new-cert", CaCert: "ca"}, nil
}

func startFakeIngestion(t *testing.T, p *enrollPKI) (*fakeIngestion, int) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIngestion{caPool: p.caPool}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{p.server},
		ClientCAs:    p.caPool,
		ClientAuth:   tls.VerifyClientCertIfGiven, // サーバの ingestion.ClientAuth と同じ
		MinVersion:   tls.VersionTLS13,
	})))
	v1.RegisterIngestionServiceServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return f, lis.Addr().(*net.TCPAddr).Port
}

func enrollTestClient(p *enrollPKI, port int, clientCert, clientKey string) *GRPCClient {
	cfg := &config.Config{}
	cfg.Agent.ID = enrollTestAgentID
	cfg.Server = config.ServerConfig{
		URL:        "https://127.0.0.1",
		GRPCPort:   port,
		CACert:     p.caFile,
		ClientCert: clientCert,
		ClientKey:  clientKey,
	}
	return NewGRPCClient(cfg, nil, nil)
}

// 有効な証明書を持つ端末が、TLS の取り込み口で証明書を更新できること。
func TestRenewCertificate_PresentsCurrentCertOverTLS(t *testing.T) {
	p := newEnrollPKI(t)
	f, port := startFakeIngestion(t, p)
	c := enrollTestClient(p, port, p.agentCert, p.agentKey)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := c.RenewCertificate(ctx, "one-time-token"); err != nil {
		t.Fatalf("有効な証明書を持つ端末が更新できません: %v\n"+
			"更新でいまの証明書を提示していない形です。TLS の取り込み口では更新が一度も通りません", err)
	}
	f.mu.Lock()
	seen := append([]string(nil), f.certCN...)
	f.mu.Unlock()
	if len(seen) != 1 || seen[0] != enrollTestAgentID {
		t.Fatalf("サーバが見た証明書の CN = %q, want [%q]", seen, enrollTestAgentID)
	}
	got, err := os.ReadFile(p.agentCert)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != renewedCertPEM {
		t.Fatalf("更新後の証明書が保存されていません: %q", got)
	}
	// いまの鍵による所持証明を付けていること（docs/design/証明書更新の所持証明.md）。
	f.mu.Lock()
	proofs := append([]error(nil), f.proofErr...)
	f.mu.Unlock()
	if len(proofs) != 1 || proofs[0] != nil {
		t.Fatalf("更新に正しい所持証明が付いていません: %v\n"+
			"署名口は、一度でも証明つきで更新した端末の証明なしの更新を断ります", proofs)
	}
}

// 証明書をまだ持たない端末は、TLS の取り込み口に証明書なしで登録できること
// （更新のために証明書を積む変更が、新規登録まで証明書を要求しないこと）。
func TestEnroll_NewAgentOverTLSWithoutCert(t *testing.T) {
	p := newEnrollPKI(t)
	f, port := startFakeIngestion(t, p)
	missing := filepath.Join(p.dir, "not-yet")
	c := enrollTestClient(p, port, missing+".crt", missing+".key")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resp, err := c.Enroll(ctx, &EnrollRequest{Token: "enroll-token", Hostname: "h", CSR: "csr"})
	if err != nil {
		t.Fatalf("新しい端末が TLS で登録できません: %v", err)
	}
	if resp.AgentID != enrollTestAgentID {
		t.Fatalf("AgentID = %q", resp.AgentID)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.certCN) != 1 || f.certCN[0] != "" {
		t.Fatalf("新規登録で証明書が提示されました: %q", f.certCN)
	}
}
