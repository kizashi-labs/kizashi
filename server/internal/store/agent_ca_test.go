package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/srcscan"
)

func writeTestAgentCA(t *testing.T, dir, cn string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certPath, keyPath = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	// Write through a temporary name and rename, as a CA rotation would.
	for p, b := range map[string][]byte{
		certPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPath:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(p+".new", b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(p+".new", p); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath
}

func countingCache() (*agentCACache, *int) {
	reads := 0
	return &agentCACache{readFile: func(p string) ([]byte, error) {
		reads++
		return os.ReadFile(p)
	}}, &reads
}

// The CA is read once and reused: Enroll no longer opens ca.key per call.
func TestAgentCACache_ReadsTheKeyOnce(t *testing.T) {
	certPath, keyPath := writeTestAgentCA(t, t.TempDir(), "ca-1")
	c, reads := countingCache()
	for i := 0; i < 20; i++ {
		ca, err := c.load(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if ca.cert.Subject.CommonName != "ca-1" || ca.key == nil {
			t.Fatalf("loaded %+v", ca.cert.Subject)
		}
	}
	if *reads != 2 {
		t.Errorf("files read %d times for 20 signings, want 2 (ca.crt and ca.key once)", *reads)
	}
}

// Replacing the CA files takes effect on the next signing, without a restart.
func TestAgentCACache_PicksUpARotatedCA(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestAgentCA(t, dir, "ca-1")
	c, _ := countingCache()
	if _, err := c.load(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	writeTestAgentCA(t, dir, "ca-2")
	ca, err := c.load(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := ca.cert.Subject.CommonName; got != "ca-2" {
		t.Errorf("after rotation the cache still signs with %q", got)
	}
}

// A broken CA is not cached: fixing the file takes effect on the next call,
// and a missing file is an error, not the previous CA.
func TestAgentCACache_DoesNotKeepFailures(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestAgentCA(t, dir, "ca-1")
	good, _ := os.ReadFile(keyPath)
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := countingCache()
	if _, err := c.load(certPath, keyPath); err == nil {
		t.Fatal("broken key accepted")
	}
	if err := os.WriteFile(keyPath, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.load(certPath, keyPath); err != nil {
		t.Fatalf("fixed key still rejected: %v", err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := c.load(certPath, keyPath); err == nil {
		t.Error("the key file is gone, but the cached CA was still used")
	}
}

// SignCSR needs a database for the token check, so the wiring is checked in
// its source: the CA comes from the cache, and the files are not read there.
func TestSignCSR_UsesTheCachedCA(t *testing.T) {
	src, err := srcscan.ReadCode("agents.go")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(src, "func (s *AgentStore) SignCSRWithCA(")
	if i < 0 {
		t.Fatal("SignCSRWithCA not found")
	}
	end := strings.Index(src[i:], "\n}\n")
	if end < 0 {
		t.Fatal("SignCSRWithCA の終わりが見つかりません")
	}
	body := srcscan.Code([]byte(src[i : i+end]))
	if !strings.Contains(body, "sharedAgentCA.load(caCertFile, caKeyFile)") {
		t.Error("SignCSRWithCA does not take the CA from sharedAgentCA")
	}
	if strings.Contains(body, "os.ReadFile") {
		t.Error("SignCSRWithCA reads a file itself; the CA key would be read on every enrollment again")
	}
}
