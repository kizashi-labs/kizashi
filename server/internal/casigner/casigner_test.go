package casigner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

const testToken = "0123456789abcdef0123456789abcdef-test"

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T) *ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{cert: c, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (c *ca) loader() CALoadFunc {
	return func() (*x509.Certificate, any, []byte, error) { return c.cert, c.key, c.pem, nil }
}

func serve(t *testing.T, s *Server) *Client {
	t.Helper()
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return NewClient(hs.URL, func() (string, error) { return testToken, nil })
}

func csrFor(t *testing.T, tmpl *x509.CertificateRequest) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func parseCert(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(p))
	if b == nil {
		t.Fatal("not PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Agent certificates: the request reaches the store's signer unchanged, and
// the store's refusals come back as the store's errors, so Enroll maps them
// exactly as when ingestion signed by itself.
func TestAgentCert_PassesThroughAndMapsRefusals(t *testing.T) {
	var got []string
	sign := func(_ context.Context, tok, id, csr string, _ store.RenewalProof) (string, string, string, error) {
		got = []string{tok, id, csr}
		switch tok {
		case "bad":
			return "", "", "", store.ErrInvalidEnrollmentToken
		case "other-key":
			return "", "", "", fmt.Errorf("%w: x", store.ErrAgentKeyMismatch)
		case "broken":
			return "", "", "", errors.New("CA秘密鍵の読み込みに失敗しました")
		}
		return "CERT", "CA", "id-from-store", nil
	}
	s, err := NewServer(testToken, sign, newCA(t).loader(), nil)
	if err != nil {
		t.Fatal(err)
	}
	c := serve(t, s)
	ctx := context.Background()

	cert, caPEM, id, err := c.SignAgentCSR(ctx, "renew:tok", "proposed", "CSR", store.RenewalProof{})
	if err != nil || cert != "CERT" || caPEM != "CA" || id != "id-from-store" {
		t.Fatalf("= %q %q %q %v", cert, caPEM, id, err)
	}
	if strings.Join(got, ",") != "renew:tok,proposed,CSR" {
		t.Errorf("store got %v", got)
	}

	if _, _, _, err := c.SignAgentCSR(ctx, "bad", "p", "CSR", store.RenewalProof{}); !errors.Is(err, store.ErrInvalidEnrollmentToken) {
		t.Errorf("invalid token: err = %v, want store.ErrInvalidEnrollmentToken", err)
	}
	if _, _, _, err := c.SignAgentCSR(ctx, "other-key", "p", "CSR", store.RenewalProof{}); !errors.Is(err, store.ErrAgentKeyMismatch) {
		t.Errorf("key mismatch: err = %v, want store.ErrAgentKeyMismatch", err)
	}
	_, _, _, err = c.SignAgentCSR(ctx, "broken", "p", "CSR", store.RenewalProof{})
	if err == nil || errors.Is(err, ErrUnavailable) || errors.Is(err, store.ErrInvalidEnrollmentToken) {
		t.Errorf("server-side failure: err = %v, want a plain error (Internal)", err)
	}
}

// Without the shared secret nothing is signed — not even with a valid
// enrollment token. Other containers on the same network cannot ask.
func TestRequiresTheSharedSecret(t *testing.T) {
	called := false
	sign := func(context.Context, string, string, string, store.RenewalProof) (string, string, string, error) {
		called = true
		return "CERT", "CA", "id", nil
	}
	s, _ := NewServer(testToken, sign, newCA(t).loader(), []string{"127.0.0.1"})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	for _, tok := range []string{"", "wrong-wrong-wrong-wrong-wrong-wrong-wrong", testToken + "x"} {
		c := NewClient(hs.URL, func() (string, error) { return tok, nil })
		if _, _, _, err := c.SignAgentCSR(context.Background(), "t", "p", "CSR", store.RenewalProof{}); err == nil {
			t.Errorf("token %q: agent certificate signed", tok)
		}
		if _, _, err := c.SignServerCSR(context.Background(), csrFor(t, &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}})); err == nil {
			t.Errorf("token %q: server certificate signed", tok)
		}
		if _, err := c.CACert(context.Background()); err == nil {
			t.Errorf("token %q: CA certificate returned", tok)
		}
	}
	if called {
		t.Error("the store's signer ran for an unauthenticated request")
	}
}

// Server certificates: only for names in the api's INGESTION_TLS_HOSTS, only
// serverAuth, never a CA — whatever the CSR asks for.
func TestServerCert_OnlyAllowedNamesAndOnlyServerAuth(t *testing.T) {
	authority := newCA(t)
	s, _ := NewServer(testToken, nil, authority.loader(), []string{"edr.example.com", "10.0.0.5"})
	c := serve(t, s)
	ctx := context.Background()

	// A CSR that asks for more than it may have: CA basic constraints and
	// clientAuth, through requested extensions.
	bc, _ := asn1.Marshal(struct {
		IsCA bool `asn1:"optional"`
	}{true})
	eku, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 2}})
	greedy := csrFor(t, &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: "edr.example.com"},
		DNSNames:    []string{"EDR.example.com"},
		IPAddresses: []net.IP{net.ParseIP("10.0.0.5")},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: bc},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: eku},
		},
	})
	certPEM, caPEM, err := c.SignServerCSR(ctx, greedy)
	if err != nil {
		t.Fatalf("allowed names refused: %v", err)
	}
	if caPEM != string(authority.pem) {
		t.Error("the CA certificate returned is not the signer's")
	}
	leaf := parseCert(t, certPEM)
	if leaf.IsCA {
		t.Error("server certificate is a CA; the CSR's basic constraints were honoured")
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("EKU = %v, want serverAuth only", leaf.ExtKeyUsage)
	}
	pool := x509.NewCertPool()
	pool.AddCert(authority.cert)
	for _, h := range []string{"edr.example.com", "10.0.0.5"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: h}); err != nil {
			t.Errorf("does not verify for %s: %v", h, err)
		}
	}

	for _, bad := range []*x509.CertificateRequest{
		{DNSNames: []string{"evil.example.com"}},
		{DNSNames: []string{"edr.example.com", "evil.example.com"}},
		{IPAddresses: []net.IP{net.ParseIP("10.0.0.6")}},
	} {
		if _, _, err := c.SignServerCSR(ctx, csrFor(t, bad)); !errors.Is(err, ErrForbiddenHost) {
			t.Errorf("%v %v: err = %v, want ErrForbiddenHost", bad.DNSNames, bad.IPAddresses, err)
		}
	}
	if _, _, err := c.SignServerCSR(ctx, csrFor(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "edr.example.com"}})); err == nil {
		t.Error("a CSR without SANs was signed")
	}
}

// With INGESTION_TLS_HOSTS unset on the api, no server certificate at all.
func TestServerCert_NoneWhenNoHostsAreConfigured(t *testing.T) {
	s, _ := NewServer(testToken, nil, newCA(t).loader(), nil)
	c := serve(t, s)
	if _, _, err := c.SignServerCSR(context.Background(), csrFor(t, &x509.CertificateRequest{DNSNames: []string{"localhost"}})); !errors.Is(err, ErrForbiddenHost) {
		t.Fatalf("err = %v, want ErrForbiddenHost", err)
	}
}

// Unreachable is ErrUnavailable (Enroll answers Unavailable, the agent keeps
// its token); so is a token file the api has not written yet.
func TestUnreachableIsUnavailable(t *testing.T) {
	hs := httptest.NewServer(nil)
	url := hs.URL
	hs.Close()
	c := NewClient(url, func() (string, error) { return testToken, nil })
	if _, _, _, err := c.SignAgentCSR(context.Background(), "t", "p", "CSR", store.RenewalProof{}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("closed port: err = %v, want ErrUnavailable", err)
	}
	c = NewClient(url, TokenFromFileForTest(filepath.Join(t.TempDir(), "missing")))
	if _, _, _, err := c.SignAgentCSR(context.Background(), "t", "p", "CSR", store.RenewalProof{}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no token file yet: err = %v, want ErrUnavailable", err)
	}
}

func TestLoadOrCreateToken(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "token")
	a, err := LoadOrCreateToken(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) < minTokenLen {
		t.Fatalf("token %q too short", a)
	}
	b, err := LoadOrCreateToken(p)
	if err != nil || b != a {
		t.Fatalf("second call = %q, %v; want the same token", b, err)
	}
	// ingestion reads the same file.
	t.Setenv("CA_SIGNER_TOKEN", "")
	t.Setenv("CA_SIGNER_TOKEN_FILE", p)
	if got, err := TokenFromEnv()(); err != nil || got != a {
		t.Fatalf("TokenFromEnv = %q, %v", got, err)
	}

	short := filepath.Join(t.TempDir(), "short")
	_ = os.WriteFile(short, []byte("abc\n"), 0o600)
	if _, err := LoadOrCreateToken(short); err == nil {
		t.Error("a short token file was accepted")
	}
	if _, err := NewServer("short", nil, nil, nil); err == nil {
		t.Error("NewServer accepted a short token")
	}
}

// TokenFromFileForTest reads the token file the way ingestion does.
func TokenFromFileForTest(path string) func() (string, error) {
	return func() (string, error) { return readToken(path) }
}
