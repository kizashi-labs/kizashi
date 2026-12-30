package transport

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
)

// goldenRenewalProofMessage pins the exact bytes the agent signs. **The same
// literal is in server/internal/store/renewal_proof_test.go** — the two
// modules cannot share the function, so if either side changes the format,
// its own test fails before the signer starts refusing every renewal.
const goldenRenewalProofMessage = "edr-renew-v1\n" +
	"6f1d2c3b-0000-4000-8000-000000000001\n" +
	"9219ae73fd8816a4af78e17372d842fd268a1f9719fd778b90fda5e7f6473cbc\n" +
	"b425c7956cda09539e8eff84f84c9f1055d7825cb4e883d2a8082636dd828e47"

func TestRenewalProofMessageMatchesTheServer(t *testing.T) {
	got := string(renewalProofMessage("6f1d2c3b-0000-4000-8000-000000000001", "renewal-token-1", []byte("csr-der-bytes")))
	if got != goldenRenewalProofMessage {
		t.Fatalf("所持証明の署名対象がサーバと違います。サーバ（server/internal/store/renewal_proof.go）が"+
			"断るようになります:\n got %q\nwant %q", got, goldenRenewalProofMessage)
	}
}

// verifyProofLikeTheSigner checks a renewal's proof the way the CA signer does
// (server/internal/store/renewal_proof.go verifyRenewalProof): our CA issued
// the certificate for client auth, its CN is the agent, and the signature over
// the message verifies with its key.
func verifyProofLikeTheSigner(roots *x509.CertPool, agentID, token string, req *v1.EnrollRequest) error {
	if req.GetRenewalCert() == "" || len(req.GetRenewalProof()) == 0 {
		return errors.New("所持証明が付いていない")
	}
	b, _ := pem.Decode([]byte(req.GetRenewalCert()))
	if b == nil {
		return errors.New("証明書が PEM ではない")
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return err
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("CA の発行した証明書ではない: %w", err)
	}
	if leaf.Subject.CommonName != agentID {
		return fmt.Errorf("CN %q は %q ではない", leaf.Subject.CommonName, agentID)
	}
	csr, _ := pem.Decode([]byte(req.GetCsr()))
	if csr == nil {
		return errors.New("CSR が PEM ではない")
	}
	return verifyProofSignature(leaf.PublicKey, renewalProofMessage(agentID, token, csr.Bytes), req.GetRenewalProof())
}

func verifyProofSignature(pub any, msg, sig []byte) error {
	digest := sha256.Sum256(msg)
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			return errors.New("ECDSA の署名が合わない")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("Ed25519 の署名が合わない")
		}
	default:
		return fmt.Errorf("扱えない鍵 %T", pub)
	}
	return nil
}

func selfSignedClientCert(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: enrollTestAgentID},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// 端末の鍵は既定で RSA（RenewCertificate が作る）。ECDSA・Ed25519 の証明書を
// 手で入れた端末も、サーバと同じ方式で署名すること。
func TestSignRenewalProofForEveryKeyType(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER := []byte("csr-der-bytes")
	for name, key := range map[string]crypto.Signer{"RSA": rsaKey, "ECDSA": ecKey, "Ed25519": edKey} {
		cur := selfSignedClientCert(t, key)
		certPEM, sig, err := signRenewalProof(cur, enrollTestAgentID, "tok", csrDER)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, _ := pem.Decode([]byte(certPEM))
		if b == nil || string(b.Bytes) != string(cur.Certificate[0]) {
			t.Fatalf("%s: 送る証明書がいまの証明書ではない", name)
		}
		if err := verifyProofSignature(key.Public(), renewalProofMessage(enrollTestAgentID, "tok", csrDER), sig); err != nil {
			t.Errorf("%s: サーバと同じ方式で検証できない: %v", name, err)
		}
		// 別のトークン・別の CSR への署名としては通らない（使い回せない）。
		if verifyProofSignature(key.Public(), renewalProofMessage(enrollTestAgentID, "other", csrDER), sig) == nil {
			t.Errorf("%s: 署名がトークンに縛られていない", name)
		}
	}
	if _, _, err := signRenewalProof(tls.Certificate{}, enrollTestAgentID, "tok", csrDER); err == nil {
		t.Error("いまの証明書が無いのに所持証明を作った")
	}
}
