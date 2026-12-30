package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/casigner"
	"github.com/edr-platform/server/internal/cert"
	"github.com/edr-platform/server/internal/ingestion"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: key, pool: pool,
		pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// fakeSigner stands in for the api's signer: it signs with a CA the test holds,
// through the same cert.SignServerCSR the real one uses, and never gives the
// key to the caller — the way ingestion now works.
type fakeSigner struct {
	ca          *testCA
	allowed     map[string]bool
	unavailable int // answer ErrUnavailable this many times first
	calls       int
}

func (f *fakeSigner) CACert(context.Context) (string, error) {
	f.calls++
	if f.unavailable > 0 {
		f.unavailable--
		return "", fmt.Errorf("%w: starting", casigner.ErrUnavailable)
	}
	return f.ca.pem, nil
}

func (f *fakeSigner) SignServerCSR(_ context.Context, csrPEM string) (string, string, error) {
	f.calls++
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", "", err
	}
	for _, h := range cert.CSRHosts(csr) {
		if f.allowed != nil && !f.allowed[h] {
			return "", "", fmt.Errorf("%w: %s", casigner.ErrForbiddenHost, h)
		}
	}
	der, err := cert.SignServerCSR(f.ca.cert, f.ca.key, csr, time.Hour)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), f.ca.pem, nil
}

func clearTLSEnv(t *testing.T) {
	t.Setenv("CA_CERT_FILE", "")
	t.Setenv("TLS_CERT_FILE", "")
	t.Setenv("TLS_KEY_FILE", "")
}

// TLS_CERT_FILE unset: the server certificate comes from the agents' CA via
// the signer, so an agent holding only ca.crt can verify it for every
// INGESTION_TLS_HOSTS name — and ingestion never held the CA key.
func TestIngestionTLSConfig_IssuesFromTheAgentCA(t *testing.T) {
	ca := newTestCA(t)
	clearTLSEnv(t)
	t.Setenv("INGESTION_TLS_HOSTS", " edr.example.com, 10.0.0.5 ")

	cfg, err := ingestionTLSConfig(context.Background(), &fakeSigner{ca: ca})
	if err != nil {
		t.Fatalf("ingestionTLSConfig: %v", err)
	}
	if cfg.ClientAuth != ingestion.ClientAuth || cfg.ClientAuth == tls.RequireAndVerifyClientCert {
		t.Errorf("ClientAuth = %v; RequireAndVerifyClientCert makes Enroll unreachable", cfg.ClientAuth)
	}
	leaf, _ := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	for _, host := range []string{"edr.example.com", "10.0.0.5"} {
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: ca.pool}); err != nil {
			t.Errorf("an agent trusting only ca.crt cannot verify %s: %v", host, err)
		}
	}
	if leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("server certificate: IsCA=%v EKU=%v, want serverAuth only", leaf.IsCA, leaf.ExtKeyUsage)
	}
	// Client certificates are checked against the CA the signer handed out.
	if cfg.ClientCAs == nil || !cfg.ClientCAs.Equal(ca.pool) {
		t.Error("ClientCAs is not the agent CA from the signer")
	}
}

// The api may still be starting when ingestion does. Unreachable is waited
// for; it is not a reason to exit on the first try.
func TestIngestionTLSConfig_WaitsForTheSigner(t *testing.T) {
	ca := newTestCA(t)
	clearTLSEnv(t)
	t.Setenv("INGESTION_TLS_HOSTS", "127.0.0.1")
	f := &fakeSigner{ca: ca, unavailable: 1}
	if _, err := ingestionTLSConfig(context.Background(), f); err != nil {
		t.Fatalf("one unavailable answer ended the start: %v", err)
	}
}

// Anything other than "unreachable" is final: a refused name must stop the
// start, not be retried for two minutes and then look like a timeout.
func TestIngestionTLSConfig_ForbiddenHostIsFinal(t *testing.T) {
	ca := newTestCA(t)
	clearTLSEnv(t)
	t.Setenv("INGESTION_TLS_HOSTS", "evil.example.com")
	f := &fakeSigner{ca: ca, allowed: map[string]bool{"edr.example.com": true}}
	_, err := ingestionTLSConfig(context.Background(), f)
	if err == nil || !strings.Contains(err.Error(), "INGESTION_TLS_HOSTS") {
		t.Fatalf("err = %v, want the signer's refusal naming INGESTION_TLS_HOSTS", err)
	}
	if f.calls != 2 { // CACert + one SignServerCSR
		t.Errorf("signer called %d times; a refusal was retried", f.calls)
	}
}

// CA_CERT_FILE, when set, is the trust anchor (deploy/docker-compose.prod.yml
// style); it is only a certificate, the key is never read.
func TestIngestionTLSConfig_CACertFromFile(t *testing.T) {
	ca := newTestCA(t)
	clearTLSEnv(t)
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, []byte(ca.pem), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CA_CERT_FILE", p)
	t.Setenv("INGESTION_TLS_HOSTS", "127.0.0.1")
	f := &fakeSigner{ca: ca}
	if _, err := ingestionTLSConfig(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if f.calls != 1 { // only the server certificate
		t.Errorf("signer called %d times, want 1 (the CA came from the file)", f.calls)
	}
}

func TestIngestionTLSConfig_NeedsHostsWhenIssuing(t *testing.T) {
	clearTLSEnv(t)
	t.Setenv("INGESTION_TLS_HOSTS", "")
	if _, err := ingestionTLSConfig(context.Background(), &fakeSigner{ca: newTestCA(t)}); err == nil {
		t.Fatal("expected an error naming INGESTION_TLS_HOSTS")
	}
}

// The listener refuses to start on a bad INGESTION_TLS_HOSTS instead of
// issuing a certificate no agent can verify.
func TestIngestionTLSConfig_RejectsAHostWithAPort(t *testing.T) {
	clearTLSEnv(t)
	t.Setenv("INGESTION_TLS_HOSTS", "edr.example.com:9091")
	if _, err := ingestionTLSConfig(context.Background(), &fakeSigner{ca: newTestCA(t)}); err == nil || !strings.Contains(err.Error(), "INGESTION_TLS_HOSTS") {
		t.Fatalf("err = %v, want an error naming INGESTION_TLS_HOSTS", err)
	}
}

// The IPv6 host given in URL form must verify as that IP address.
func TestIngestionTLSConfig_BracketedIPv6Verifies(t *testing.T) {
	ca := newTestCA(t)
	clearTLSEnv(t)
	t.Setenv("INGESTION_TLS_HOSTS", "[::1]")
	cfg, err := ingestionTLSConfig(context.Background(), &fakeSigner{ca: ca})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.pool, DNSName: "::1"}); err != nil {
		t.Errorf("certificate for [::1] does not verify for ::1: %v", err)
	}
}

// ingestion のコードは CA の秘密鍵を読まない。compose で鍵を渡さなくなった
// （casigner の契約テスト）ので、読みにいけば起動か登録が失敗する —— だから
// 読みにいく経路そのものを残さない。埋め込んだ store の SignCSR は鍵を読むので、
// adapter が同名のメソッドで覆っていることも確かめる（覆いが消えると、登録は
// 「/certs/ca.key が無い」で全部 Internal になる）。
func TestIngestionNeverReadsTheCAKey(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources: %v", err)
	}
	forbidden := []string{"CA_KEY_FILE", "ca.key", "ParseCA(", "NewCAManager(", "LoadAgentCA(", "SignCSRWithCA(", "StoreSigner("}
	var sawOverride bool
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, s := range forbidden {
			if strings.Contains(src, s) {
				t.Errorf("%s に %q がある。CA の秘密鍵を扱うのは api だけ（internal/casigner）", f, s)
			}
		}
		if strings.Contains(src, "func (a *agentStoreAdapter) SignCSR(") {
			sawOverride = true
		}
	}
	if !sawOverride {
		t.Error("agentStoreAdapter が SignCSR を覆っていない。埋め込んだ store.SignCSR（CA の鍵を読む）が使われる")
	}
}

func TestOnlyLoopback(t *testing.T) {
	for _, tc := range []struct {
		hosts []string
		want  bool
	}{
		{[]string{"localhost", "127.0.0.1"}, true},
		{[]string{"::1"}, true},
		{[]string{"localhost", "edr.example.com"}, false},
		{[]string{"10.0.4.192"}, false},
		{nil, false},
	} {
		if got := onlyLoopback(tc.hosts); got != tc.want {
			t.Errorf("%v: got %v want %v", tc.hosts, got, tc.want)
		}
	}
}
