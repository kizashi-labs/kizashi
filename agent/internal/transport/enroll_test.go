package transport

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
	"sync"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	"github.com/edr-platform/agent/internal/config"
)

// fakeEnrollServer answers Enroll and records the x-agent-id it was sent.
type fakeEnrollServer struct {
	v1.UnimplementedIngestionServiceServer
	mu      sync.Mutex
	claimed []string
	calls   int
}

func (f *fakeEnrollServer) Enroll(ctx context.Context, req *v1.EnrollRequest) (*v1.EnrollResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	id := ""
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if v := md.Get("x-agent-id"); len(v) > 0 {
			id = v[0]
		}
	}
	f.claimed = append(f.claimed, id)
	return &v1.EnrollResponse{AgentId: id, SignedCert: "cert", CaCert: "ca"}, nil
}

func serveEnroll(t *testing.T, opts ...grpc.ServerOption) (*fakeEnrollServer, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f := &fakeEnrollServer{}
	srv := grpc.NewServer(opts...)
	v1.RegisterIngestionServiceServer(srv, f)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return f, ln.Addr().(*net.TCPAddr).Port
}

// The installers write grpc_port = 9090 (the api) and ingestion_grpc_port =
// 9091. Only ingestion serves Enroll, so enrollment and certificate renewal
// must dial ingestion_grpc_port; they used to dial grpc_port.
func TestEnroll_DialsIngestionPortAndClaimsTheConfiguredID(t *testing.T) {
	f, port := serveEnroll(t)
	cfg := &config.Config{
		Agent: config.AgentConfig{ID: "0b5d4bb4-3c1e-4c4e-9d9b-6f2f7d1c6a11"},
		Server: config.ServerConfig{
			URL:               "http://127.0.0.1",
			GRPCPort:          1, // the api port — nothing serves Enroll there
			IngestionGRPCPort: port,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := Enroll(ctx, cfg, &EnrollRequest{Token: "tok", CSR: "csr"})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.claimed) != 1 || f.claimed[0] != cfg.Agent.ID {
		t.Errorf("server saw x-agent-id %v, want [%s]", f.claimed, cfg.Agent.ID)
	}
	if resp.AgentID != cfg.Agent.ID {
		t.Errorf("AgentID = %q", resp.AgentID)
	}
}

// `edr-agent --enroll` builds a config with only grpc_port = 9091 and no ID.
// It must keep working: grpc_port is the fallback, and no ID is claimed.
func TestEnroll_LegacyEnrollConfigStillWorks(t *testing.T) {
	f, port := serveEnroll(t)
	cfg := &config.Config{Server: config.ServerConfig{URL: "http://127.0.0.1", GRPCPort: port}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := Enroll(ctx, cfg, &EnrollRequest{Token: "tok", CSR: "csr"}); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.claimed) != 1 || f.claimed[0] != "" {
		t.Errorf("server saw x-agent-id %v, want none", f.claimed)
	}
}

// Debt P1-13 残 1: why the ingestion listener must not use
// RequireAndVerifyClientCert. That is what cmd/ingestion/main.go used to do for
// the whole listener, so an agent without a client certificate was refused at
// the handshake before any RPC — including Enroll, the one that hands the
// certificate out. The listener now uses VerifyClientCertIfGiven and enforces
// the certificate per RPC (server/internal/ingestion/client_auth.go); this
// keeps the old failure reproducible.
func TestEnroll_ImpossibleAgainstRequireAndVerifyClientCert(t *testing.T) {
	dir := t.TempDir()
	caPEM, serverCert := testCAAndServerCert(t)
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	f, port := serveEnroll(t, grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert, // as cmd/ingestion/main.go
		MinVersion:   tls.VersionTLS13,
	})))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// With the CA configured (the best an installer could do): TLS, no client cert.
	withCA := &config.Config{Server: config.ServerConfig{
		URL: "https://127.0.0.1", IngestionGRPCPort: port, CACert: caPath,
	}}
	if _, err := Enroll(ctx, withCA, &EnrollRequest{Token: "tok", CSR: "csr"}); err == nil {
		t.Fatal("Enroll succeeded without a client certificate against RequireAndVerifyClientCert")
	}

	// What install.ps1 actually writes: no ca_cert, so the agent speaks plaintext.
	plain := &config.Config{Server: config.ServerConfig{URL: "http://127.0.0.1", IngestionGRPCPort: port}}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if _, err := Enroll(ctx2, plain, &EnrollRequest{Token: "tok", CSR: "csr"}); err == nil {
		t.Fatal("a plaintext client reached a TLS listener")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls != 0 {
		t.Errorf("Enroll handler ran %d times; the handshake should have refused every call", f.calls)
	}
}

func testCAAndServerCert(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(srvKey)
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pair
}
