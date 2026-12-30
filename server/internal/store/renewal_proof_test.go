package store

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// proofFixture: a CA, an agent certificate it issued, and the agent's key.
type proofFixture struct {
	ca      *x509.Certificate
	caKey   *ecdsa.PrivateKey
	agentID string
	certPEM string
	leaf    *x509.Certificate
	key     crypto.Signer
	pin     string
	csrDER  []byte
	token   string
}

func newProofCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test agent CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, k
}

func issueProofCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, pub any, eku x509.ExtKeyUsage, notAfter time.Time) (string, *x509.Certificate) {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), c
}

func newProofFixture(t *testing.T, key crypto.Signer) *proofFixture {
	t.Helper()
	ca, caKey := newProofCA(t)
	f := &proofFixture{ca: ca, caKey: caKey, agentID: "6f1d2c3b-0000-4000-8000-000000000001", key: key, token: "renewal-token-1"}
	f.certPEM, f.leaf = issueProofCert(t, ca, caKey, f.agentID, key.Public(), x509.ExtKeyUsageClientAuth, time.Now().Add(24*time.Hour))
	sum := sha256.Sum256(f.leaf.RawSubjectPublicKeyInfo)
	f.pin = hex.EncodeToString(sum[:])
	newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.csrDER, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: f.agentID}}, newKey)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// signProof is what the agent does: sign RenewalProofMessage with its current key.
func signProof(t *testing.T, key crypto.Signer, msg []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(msg)
	var sig []byte
	var err error
	switch k := key.(type) {
	case *rsa.PrivateKey:
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	case *ecdsa.PrivateKey:
		sig, err = ecdsa.SignASN1(rand.Reader, k, digest[:])
	default:
		t.Fatalf("unexpected key %T", key)
	}
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (f *proofFixture) proof(t *testing.T) RenewalProof {
	return RenewalProof{CertPEM: f.certPEM, Signature: signProof(t, f.key, RenewalProofMessage(f.agentID, f.token, f.csrDER))}
}

func (f *proofFixture) verify(p RenewalProof, pins []string) error {
	roots := x509.NewCertPool()
	roots.AddCert(f.ca)
	return verifyRenewalProof(roots, f.agentID, f.token, f.csrDER, p, pins, time.Now())
}

// TestRenewalProofTrustsEveryCAInTheBundle: during a CA rotation ca.crt holds
// the new CA and the old one. ingestion accepts both (AppendCertsFromPEM), so an
// agent still on an old-CA certificate connects and must be able to renew.
func TestRenewalProofTrustsEveryCAInTheBundle(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newProofFixture(t, key) // 端末の証明書は旧 CA（f.ca）が出したもの
	newCA, newKey := newProofCA(t)
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCA.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw})...)
	// 署名に使うのは先頭の新 CA（store.LoadAgentCA と同じ）。
	ca := &agentCA{cert: newCA, key: newKey, certPEM: bundle}
	if err := verifyRenewalProof(agentCARoots(ca), f.agentID, f.token, f.csrDER, f.proof(t), []string{f.pin}, time.Now()); err != nil {
		t.Fatalf("束ねた旧 CA の証明書で、正しい所持証明を断った: %v", err)
	}
	// 束ねていなければ（新 CA だけ）、旧 CA の証明書は通らない。
	only := &agentCA{cert: newCA, key: newKey, certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCA.Raw})}
	if err := verifyRenewalProof(agentCARoots(only), f.agentID, f.token, f.csrDER, f.proof(t), []string{f.pin}, time.Now()); err == nil {
		t.Fatal("ca.crt に無い CA の証明書を通した")
	}
}

func TestRenewalProofAcceptsTheAgentsOwnKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"RSA（エージェントの既定）": rsaKey, "ECDSA": ecKey} {
		f := newProofFixture(t, key)
		if err := f.verify(f.proof(t), []string{f.pin}); err != nil {
			t.Errorf("%s: 正しい所持証明を断った: %v", name, err)
		}
		// 1 つ前の鍵（更新の直後に古い証明書で来た端末）も通す。
		if err := f.verify(f.proof(t), []string{"00" + f.pin[2:], f.pin}); err != nil {
			t.Errorf("%s: 1 つ前の記録の鍵で断った: %v", name, err)
		}
		// 鍵の記録が無い端末（指紋を記録する前に登録した端末）は、CA・CN・署名で決める。
		if err := f.verify(f.proof(t), nil); err != nil {
			t.Errorf("%s: 鍵の記録が無い端末を断った: %v", name, err)
		}
	}
}

// TestRenewalProofRefusesWhatACompromisedIngestionCanBuild: the attacks this
// exists for. ingestion sees every agent's certificate and every renewal token,
// but holds no agent's private key.
func TestRenewalProofRefusesWhatACompromisedIngestionCanBuild(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := newProofFixture(t, key)
	good := f.proof(t)
	pins := []string{f.pin}

	attacker, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// 攻撃者が正規に持つ別の端末の証明書（同じ CA が出したもの）。
	otherPEM, _ := issueProofCert(t, f.ca, f.caKey, "6f1d2c3b-0000-4000-8000-0000000000ff", attacker.Public(), x509.ExtKeyUsageClientAuth, time.Now().Add(24*time.Hour))
	// 別の CA が出した、CN だけ被害端末の証明書。
	foreignCA, foreignKey := newProofCA(t)
	forgedPEM, _ := issueProofCert(t, foreignCA, foreignKey, f.agentID, attacker.Public(), x509.ExtKeyUsageClientAuth, time.Now().Add(24*time.Hour))
	// 同じ CA・同じ CN だが、記録と違う鍵（盗んだ古い鍵など）。
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stalePEM, _ := issueProofCert(t, f.ca, f.caKey, f.agentID, oldKey.Public(), x509.ExtKeyUsageClientAuth, time.Now().Add(24*time.Hour))
	serverPEM, _ := issueProofCert(t, f.ca, f.caKey, f.agentID, key.Public(), x509.ExtKeyUsageServerAuth, time.Now().Add(24*time.Hour))
	expiredPEM, _ := issueProofCert(t, f.ca, f.caKey, f.agentID, key.Public(), x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Minute))

	msg := RenewalProofMessage(f.agentID, f.token, f.csrDER)
	otherCSR := append([]byte{}, f.csrDER...)
	otherCSR[len(otherCSR)-1] ^= 1

	cases := map[string]RenewalProof{
		"被害端末の証明書＋攻撃者の鍵の署名":  {CertPEM: f.certPEM, Signature: signProof(t, attacker, msg)},
		"攻撃者自身の証明書（CN が違う）":  {CertPEM: otherPEM, Signature: signProof(t, attacker, msg)},
		"別の CA が出した証明書":      {CertPEM: forgedPEM, Signature: signProof(t, attacker, msg)},
		"記録に無い鍵（盗んだ古い鍵）":     {CertPEM: stalePEM, Signature: signProof(t, oldKey, msg)},
		"クライアント認証用でない証明書":    {CertPEM: serverPEM, Signature: good.Signature},
		"期限切れの証明書":           {CertPEM: expiredPEM, Signature: good.Signature},
		"別の CSR への署名（使い回し）":  {CertPEM: f.certPEM, Signature: signProof(t, key, RenewalProofMessage(f.agentID, f.token, otherCSR))},
		"別の更新トークンへの署名（使い回し）": {CertPEM: f.certPEM, Signature: signProof(t, key, RenewalProofMessage(f.agentID, "renewal-token-0", f.csrDER))},
		"署名の改ざん":             {CertPEM: f.certPEM, Signature: append(append([]byte{}, good.Signature[:len(good.Signature)-1]...), good.Signature[len(good.Signature)-1]^1)},
		"証明書が無い":             {Signature: good.Signature},
		"署名が無い":              {CertPEM: f.certPEM},
		"証明書が PEM でない":       {CertPEM: "not a certificate", Signature: good.Signature},
	}
	for name, p := range cases {
		if err := f.verify(p, pins); err == nil {
			t.Errorf("%s: 断るべき所持証明を通した", name)
		}
	}
	// ★乗っ取られた ingestion は cert_pubkey_sha256 を書ける（登録の経路で正当に書く列）。
	// 記録を攻撃者の鍵に書き換え、攻撃者が正規に持つ別の端末の証明書を出すと、
	// CA・鍵の記録・署名はすべて合う。**止めるのは CN の照合だけ。**
	otherLeaf := mustParsePEM(t, otherPEM)
	sum := sha256.Sum256(otherLeaf.RawSubjectPublicKeyInfo)
	rewritten := []string{hex.EncodeToString(sum[:])}
	if err := f.verify(RenewalProof{CertPEM: otherPEM, Signature: signProof(t, attacker, msg)}, rewritten); err == nil {
		t.Error("鍵の記録を書き換えたうえでの、攻撃者自身の証明書を通した（CN を見ていない）")
	}
	if err := f.verify(RenewalProof{CertPEM: otherPEM, Signature: signProof(t, attacker, msg)}, nil); err == nil {
		t.Error("鍵の記録が無い端末で、攻撃者自身の証明書を通した（CN を見ていない）")
	}

	// 基準: 同じ組み立てで正しいものは通る（上の断りが、何でも断っているせいではないこと）。
	if err := f.verify(good, pins); err != nil {
		t.Fatalf("基準の正しい所持証明が通らない: %v", err)
	}
}

func TestRenewalProofErrorsAreTokenRefusals(t *testing.T) {
	// 署名口は ErrInvalidEnrollmentToken を 403 に、ingestion は PermissionDenied に
	// 変える。所持証明の断りも同じ扱いになること（500 にすると端末は再試行し続ける）。
	for _, e := range []error{ErrRenewalProofRequired, ErrRenewalProofInvalid} {
		if !errors.Is(e, ErrInvalidEnrollmentToken) {
			t.Errorf("%v が ErrInvalidEnrollmentToken を包んでいない", e)
		}
	}
	if m := string(RenewalProofMessage("a", "t", []byte("c"))); !strings.HasPrefix(m, "edr-renew-v1\na\n") {
		t.Errorf("署名の対象の形が設計書と違う: %q", m)
	}
}

func mustParsePEM(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(p))
	if b == nil {
		t.Fatal("証明書が PEM ではない")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// goldenRenewalProofMessage pins the exact bytes an agent signs. **The same
// literal is in agent/internal/transport/renewal_proof_test.go** — the agent
// is a separate module and builds the message itself, so a format change on
// either side must fail that side's test, not every renewal in the field.
const goldenRenewalProofMessage = "edr-renew-v1\n" +
	"6f1d2c3b-0000-4000-8000-000000000001\n" +
	"9219ae73fd8816a4af78e17372d842fd268a1f9719fd778b90fda5e7f6473cbc\n" +
	"b425c7956cda09539e8eff84f84c9f1055d7825cb4e883d2a8082636dd828e47"

func TestRenewalProofMessageMatchesTheAgent(t *testing.T) {
	got := string(RenewalProofMessage("6f1d2c3b-0000-4000-8000-000000000001", "renewal-token-1", []byte("csr-der-bytes")))
	if got != goldenRenewalProofMessage {
		t.Fatalf("所持証明の署名対象がエージェントと違います。配布済みのエージェントの更新を全部断ります:\n got %q\nwant %q",
			got, goldenRenewalProofMessage)
	}
}
