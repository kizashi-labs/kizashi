package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/agentauth"
	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/transport"
)

const enrollTestID = "0b5d4bb4-3c1e-4c4e-9d9b-6f2f7d1c6a11"

type enrollCall struct {
	claimedID string
	caCert    string
	port      int
}

// stubEnroll answers like the server: it keeps a claimed ID, else assigns one,
// and records what the agent sent.
func stubEnroll(t *testing.T, assign string) *[]enrollCall {
	t.Helper()
	calls := &[]enrollCall{}
	orig := enrollRPC
	t.Cleanup(func() { enrollRPC = orig })
	enrollRPC = func(_ context.Context, cfg *config.Config, _ *transport.EnrollRequest) (*transport.EnrollResponse, error) {
		*calls = append(*calls, enrollCall{cfg.Agent.ID, cfg.Server.CACert, cfg.Server.IngestionGRPCPort})
		id := cfg.Agent.ID
		if id == "" {
			id = assign
		}
		return &transport.EnrollResponse{AgentID: id, SignedCert: selfSigned(t, id), CACert: "ca-from-server"}, nil
	}
	return calls
}

func selfSigned(t *testing.T, cn string) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func loadCfg(t *testing.T, path string) *config.Config {
	t.Helper()
	m := config.NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	return m.Get()
}

// `https://` used to switch the written config to mTLS by itself, so an agent
// enrolled against the default (plaintext) ingestion dialled TLS forever and
// never connected. Without -ca-cert the config must stay plaintext.
func TestEnrollCmd_HTTPSWithoutCAStaysPlaintext(t *testing.T) {
	calls := stubEnroll(t, enrollTestID)
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := runEnrollment(enrollOptions{serverURL: "https://edr.example.com", token: "tok", configPath: cfgPath}); err != nil {
		t.Fatal(err)
	}
	c := loadCfg(t, cfgPath)
	if c.Server.CACert != "" || c.Server.ClientCert != "" {
		t.Errorf("plaintext enrollment wrote TLS settings: %+v", c.Server)
	}
	if c.Agent.ID != enrollTestID || (*calls)[0].claimedID != "" || (*calls)[0].caCert != "" {
		t.Errorf("id=%q calls=%+v", c.Agent.ID, *calls)
	}
	if (*calls)[0].port != 9091 {
		t.Errorf("enrolled via port %d, want ingestion 9091", (*calls)[0].port)
	}
}

func TestEnrollCmd_WithCAEnrollsOverTLSAndWiresTheCertificate(t *testing.T) {
	calls := stubEnroll(t, enrollTestID)
	dir := t.TempDir()
	caSrc := filepath.Join(t.TempDir(), "downloaded-ca.pem")
	if err := os.WriteFile(caSrc, []byte(selfSigned(t, "platform CA")), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.toml")
	if err := runEnrollment(enrollOptions{serverURL: "https://edr.example.com", token: "tok", configPath: cfgPath, caCert: caSrc}); err != nil {
		t.Fatal(err)
	}
	if (*calls)[0].caCert != filepath.Join(dir, "ca.crt") {
		t.Errorf("Enroll dialled with CA %q, want the placed ca.crt", (*calls)[0].caCert)
	}
	c := loadCfg(t, cfgPath)
	if c.Server.CACert != filepath.Join(dir, "ca.crt") ||
		c.Server.ClientCert != filepath.Join(dir, "agent.crt") ||
		c.Server.ClientKey != filepath.Join(dir, "agent.key") {
		t.Errorf("server = %+v", c.Server)
	}
	for _, f := range []string{"ca.crt", "agent.crt", "agent.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s missing: %v", f, err)
		}
	}
}

// Re-running the installer used to mint a new ID every time, so the endpoint
// showed up twice. With its certificate still on disk it keeps its identity
// and does not enroll again.
func TestEnrollCmd_ReinstallKeepsTheIdentity(t *testing.T) {
	calls := stubEnroll(t, "7d3e2a51-1111-4c4e-9d9b-6f2f7d1c6a11")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(filepath.Join(dir, "agent.crt"), []byte(selfSigned(t, enrollTestID)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.key"), []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	existing := &config.Config{Agent: config.AgentConfig{ID: enrollTestID}}
	if err := runEnrollment(enrollOptions{serverURL: "http://x", token: "tok", configPath: cfgPath, existing: existing}); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 {
		t.Errorf("enrolled again (%d calls) although the certificate for %s is here", len(*calls), enrollTestID)
	}
	if got := loadCfg(t, cfgPath).Agent.ID; got != enrollTestID {
		t.Errorf("id = %q, want %q", got, enrollTestID)
	}
}

// Reinstall without the certificate (never enrolled, or it was deleted): claim
// the existing ID so the server keeps it rather than creating a second row.
func TestEnrollCmd_ReinstallWithoutCertificateClaimsTheID(t *testing.T) {
	calls := stubEnroll(t, "7d3e2a51-1111-4c4e-9d9b-6f2f7d1c6a11")
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	existing := &config.Config{Agent: config.AgentConfig{ID: enrollTestID}}
	if err := runEnrollment(enrollOptions{serverURL: "http://x", token: "tok", configPath: cfgPath, existing: existing}); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || (*calls)[0].claimedID != enrollTestID {
		t.Fatalf("calls = %+v, want one claiming %s", *calls, enrollTestID)
	}
	if got := loadCfg(t, cfgPath).Agent.ID; got != enrollTestID {
		t.Errorf("id = %q", got)
	}
}

// `--enroll` も、受け取った REST の秘密値を設定の隣に保存する。
func TestEnrollCmd_SavesTheAgentToken(t *testing.T) {
	orig := enrollRPC
	t.Cleanup(func() { enrollRPC = orig })
	enrollRPC = func(_ context.Context, cfg *config.Config, _ *transport.EnrollRequest) (*transport.EnrollResponse, error) {
		return &transport.EnrollResponse{AgentID: enrollTestID, SignedCert: selfSigned(t, enrollTestID),
			CACert: "ca-from-server", AgentToken: "rest-secret"}, nil
	}
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := runEnrollment(enrollOptions{serverURL: "http://x", token: "tok", configPath: cfgPath}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(agentauth.PathFor(cfgPath))
	if err != nil || string(b) != "rest-secret" {
		t.Fatalf("秘密値が保存されていない: %q %v", b, err)
	}
}
