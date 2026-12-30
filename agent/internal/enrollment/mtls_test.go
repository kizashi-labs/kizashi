package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/heartbeat"
	"github.com/edr-platform/agent/internal/transport"
)

// platformCA is the server's CA: it signs the ingestion server certificate and
// every agent's client certificate, and is what the installer puts in ca.crt.
type platformCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newPlatformCA(t *testing.T) *platformCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "EDR Platform CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &platformCA{cert: c, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *platformCA) sign(pub any, cn string, server bool) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	return x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
}

// fakeIngestion mirrors the server's mTLS rules (server/internal/ingestion
// client_auth.go): Enroll needs no client certificate and signs the CSR for
// the claimed ID; Heartbeat needs a verified certificate whose CN is the agent.
type fakeIngestion struct {
	v1.UnimplementedIngestionServiceServer
	ca         *platformCA
	mu         sync.Mutex
	heartbeats []string
}

func (f *fakeIngestion) Enroll(ctx context.Context, req *v1.EnrollRequest) (*v1.EnrollResponse, error) {
	id := ""
	if md, ok := metadata.FromIncomingContext(ctx); ok && len(md.Get("x-agent-id")) > 0 {
		id = md.Get("x-agent-id")[0]
	}
	block, _ := pem.Decode([]byte(req.GetCsr()))
	if block == nil {
		return nil, status.Error(codes.InvalidArgument, "bad csr")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	der, err := f.ca.sign(csr.PublicKey, id, false)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &v1.EnrollResponse{
		AgentId:    id,
		SignedCert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CaCert:     string(f.ca.pem),
	}, nil
}

func (f *fakeIngestion) Heartbeat(ctx context.Context, req *v1.HeartbeatRequest) (*v1.HeartbeatResponse, error) {
	p, _ := peer.FromContext(ctx)
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 {
		return nil, status.Error(codes.Unauthenticated, "client certificate required")
	}
	if cn := info.State.VerifiedChains[0][0].Subject.CommonName; cn != req.GetAgentId() {
		return nil, status.Error(codes.PermissionDenied, "cn mismatch")
	}
	f.mu.Lock()
	f.heartbeats = append(f.heartbeats, req.GetAgentId())
	f.mu.Unlock()
	return &v1.HeartbeatResponse{}, nil
}

func serveIngestion(t *testing.T, ca *platformCA) (*fakeIngestion, int) {
	t.Helper()
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvDER, err := ca.sign(&srvKey.PublicKey, "127.0.0.1", true)
	if err != nil {
		t.Fatal(err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	f := &fakeIngestion{ca: ca}
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    pool,
		ClientAuth:   tls.VerifyClientCertIfGiven, // as server/internal/ingestion.ClientAuth
		MinVersion:   tls.VersionTLS13,
	})))
	v1.RegisterIngestionServiceServer(gs, f)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(ln) }()
	t.Cleanup(gs.Stop)
	return f, ln.Addr().(*net.TCPAddr).Port
}

// installMTLS writes what install.ps1 / install.sh write with -IngestionTls:
// ca.crt, and agent.toml with ca_cert, client_cert and client_key (the last
// two naming files that do not exist until enrollment).
func installMTLS(t *testing.T, ca *platformCA, port int, withClientPaths bool) (dir, cfgPath string) {
	t.Helper()
	dir = t.TempDir()
	caPath := filepath.Join(dir, CAFile)
	if err := os.WriteFile(caPath, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	server := "[server]\n" +
		"url = \"https://127.0.0.1\"\n" +
		"grpc_port = 1\n" +
		"ingestion_grpc_port = " + itoa(port) + "\n" +
		"ca_cert = " + quote(caPath) + "\n"
	if withClientPaths {
		server += "client_cert = " + quote(filepath.Join(dir, CertFile)) + "\n" +
			"client_key = " + quote(filepath.Join(dir, KeyFile)) + "\n"
	}
	body := "[agent]\nid = \"" + installerID + "\"\nhostname = \"WIN-1\"\n\n" + server + "\n[logging]\nlevel = \"info\"\n"
	cfgPath = filepath.Join(dir, "agent.toml")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, TokenFile), []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, cfgPath
}

func load(t *testing.T, path string) *config.Config {
	t.Helper()
	m := config.NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	return m.Get()
}

// P1-13 残 1, end to end: a fresh endpoint holding only the platform CA enrolls
// over TLS (no client certificate yet), and the certificate it saves is what
// its next connection presents to a server that demands one.
func TestMTLS_FreshEndpointEnrollsThenConnectsWithItsCertificate(t *testing.T) {
	ca := newPlatformCA(t)
	f, port := serveIngestion(t, ca)
	_, cfgPath := installMTLS(t, ca, port, true)
	cfg := load(t, cfgPath)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Before enrollment there is no certificate, so the agent cannot connect.
	before := transport.NewGRPCClient(cfg, nil, nil)
	if err := before.Connect(ctx); err == nil {
		t.Fatal("connected over mTLS without a client certificate")
	}

	res, err := Run(ctx, cfgPath, cfg, HostInfo{Hostname: "WIN-1"}, transport.Enroll)
	if err != nil {
		t.Fatalf("enrolling over TLS: %v", err)
	}
	if res.Outcome != Enrolled || res.ConfigChanged {
		t.Errorf("result = %+v; the installer already named the certificate files, so no rewrite is needed", res)
	}

	// Same config, same client type the agent runs: now it connects and the
	// server sees its certificate.
	c := transport.NewGRPCClient(cfg, nil, nil)
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect after enrollment: %v", err)
	}
	defer c.Close()
	if _, err := c.SendHeartbeat(ctx, &heartbeat.HeartbeatRequest{AgentID: installerID}); err != nil {
		t.Fatalf("Heartbeat with the enrolled certificate: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.heartbeats) != 1 || f.heartbeats[0] != installerID {
		t.Errorf("server accepted heartbeats %v, want [%s]", f.heartbeats, installerID)
	}
}

// A config that has ca_cert but no client_cert (hand-edited, or written by an
// older installer) would dial TLS without a certificate forever. Enrollment
// fills the two keys in and says the config must be reloaded.
func TestMTLS_MissingClientPathsAreWiredIn(t *testing.T) {
	ca := newPlatformCA(t)
	_, port := serveIngestion(t, ca)
	dir, cfgPath := installMTLS(t, ca, port, false)
	cfg := load(t, cfgPath)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := Run(ctx, cfgPath, cfg, HostInfo{Hostname: "WIN-1"}, transport.Enroll)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.ConfigChanged {
		t.Error("ConfigChanged = false; the caller would keep running without the certificate")
	}
	got := load(t, cfgPath)
	if got.Server.ClientCert != filepath.Join(dir, CertFile) || got.Server.ClientKey != filepath.Join(dir, KeyFile) {
		t.Errorf("client_cert=%q client_key=%q", got.Server.ClientCert, got.Server.ClientKey)
	}
	if got.Logging.Level != "info" || got.Server.IngestionGRPCPort != port || got.Agent.ID != installerID {
		t.Errorf("rewrite disturbed the rest of the config: %+v", got)
	}
}

// Plaintext (no ca_cert): the certificate is kept but the connection mode is
// left alone — writing client_cert there would change nothing, and TLS toward a
// plaintext ingestion cannot work.
func TestRun_PlaintextConfigIsNotSwitchedToTLS(t *testing.T) {
	_, cfgPath, cfg := setup(t, "tok")
	before, _ := os.ReadFile(cfgPath)
	res, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, (&fakeServer{}).enroll)
	if err != nil || res.ConfigChanged {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(before) != string(after) {
		t.Error("plaintext config was rewritten")
	}
}

func TestSetTOMLKeys_AddsAfterAnUnterminatedHeader(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.toml")
	if err := os.WriteFile(p, []byte("[agent]\r\nid = \"x\"\r\n[server]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setTOMLKeys(p, "server", [][2]string{{"client_cert", `C:\a\agent.crt`}}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	want := "[agent]\r\nid = \"x\"\r\n[server]\r\nclient_cert = \"C:\\\\a\\\\agent.crt\"\r\n"
	if string(got) != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	var round config.Config
	if _, err := toml.DecodeFile(p, &round); err != nil || round.Server.ClientCert != `C:\a\agent.crt` {
		t.Errorf("round trip: %q, %v", round.Server.ClientCert, err)
	}
}

// A first attempt that fails (server unreachable at install time) must not be
// the last one: in mTLS mode the endpoint cannot connect at all until it has a
// certificate.
func TestRetry_KeepsTryingUntilEnrolled(t *testing.T) {
	calls := 0
	res := retry(context.Background(), func(context.Context) (Result, error) {
		calls++
		if calls < 3 {
			return Result{}, errors.New("unavailable")
		}
		return Result{Outcome: Enrolled, AgentID: installerID}, nil
	}, time.Millisecond, 4*time.Millisecond)
	if calls != 3 || res.Outcome != Enrolled {
		t.Errorf("calls=%d res=%+v", calls, res)
	}
}

func TestRetry_StopsWithTheAgent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := retry(ctx, func(context.Context) (Result, error) {
		t.Fatal("attempted after shutdown")
		return Result{}, nil
	}, time.Hour, time.Hour)
	if res.Outcome != NoToken {
		t.Errorf("res = %+v", res)
	}
}

func itoa(n int) string { return strings.TrimSpace(big.NewInt(int64(n)).String()) }
func quote(s string) string {
	return "\"" + strings.ReplaceAll(s, `\`, `\\`) + "\""
}
