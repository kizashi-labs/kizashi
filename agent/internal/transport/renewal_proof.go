package transport

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// renewalProofDomain must match server/internal/store/renewal_proof.go. The two
// modules cannot share the function, so both pin the same golden message in
// their tests (renewal_proof_test.go on each side).
const renewalProofDomain = "edr-renew-v1"

// renewalProofMessage is what the agent signs on a certificate renewal:
//
//	"edr-renew-v1\n" + agent ID + "\n" + hex(SHA-256(renewal token)) + "\n" + hex(SHA-256(new CSR DER))
//
// docs/design/証明書更新の所持証明.md §2.1.
func renewalProofMessage(agentID, renewalToken string, csrDER []byte) []byte {
	tok := sha256.Sum256([]byte(renewalToken))
	csr := sha256.Sum256(csrDER)
	return []byte(renewalProofDomain + "\n" + agentID + "\n" + hex.EncodeToString(tok[:]) + "\n" + hex.EncodeToString(csr[:]))
}

// signRenewalProof proves the agent holds the key of its current certificate:
// it returns that certificate (PEM) and a signature by its key over
// renewalProofMessage. The CA signer checks both before it consumes the
// renewal token, so a compromised ingestion — which sees every agent's
// certificate and every renewal token, but no agent's key — cannot have a
// certificate signed for another agent.
//
// RSA は PKCS#1 v1.5 / SHA-256、ECDSA は ASN.1 / SHA-256、Ed25519 はそのまま
// （サーバの verifyRenewalProof と同じ）。
func signRenewalProof(current tls.Certificate, agentID, renewalToken string, csrDER []byte) (certPEM string, sig []byte, err error) {
	if len(current.Certificate) == 0 {
		return "", nil, errors.New("いまの証明書がありません")
	}
	msg := renewalProofMessage(agentID, renewalToken, csrDER)
	digest := sha256.Sum256(msg)
	switch k := current.PrivateKey.(type) {
	case *rsa.PrivateKey:
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	case *ecdsa.PrivateKey:
		sig, err = ecdsa.SignASN1(rand.Reader, k, digest[:])
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, msg)
	default:
		return "", nil, fmt.Errorf("扱えない鍵の種類です: %T", current.PrivateKey)
	}
	if err != nil {
		return "", nil, fmt.Errorf("所持証明の署名に失敗しました: %w", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: current.Certificate[0]}))
	return certPEM, sig, nil
}
