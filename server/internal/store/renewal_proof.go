package store

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/edr-platform/server/internal/metrics"
)

// RenewalProof is what an agent sends with a certificate renewal to show that
// it holds its current private key: its current certificate, and a signature
// by that key over RenewalProofMessage. docs/design/証明書更新の所持証明.md.
//
// **確かめるのは CA 署名口（api）である。** 以前、更新の「提示された証明書の CN ＝
// 更新トークンの端末」という照合は取り込みサービス（ingestion）のコードの中にしか
// 無かった。ingestion は署名口の共有鍵と全端末の更新トークン（agents 表・NATS）を
// 持つので、乗っ取られれば任意の端末の証明書を作れた。ingestion は端末の証明書を
// 見るが秘密鍵は持たないので、この署名は作れない。
type RenewalProof struct {
	CertPEM   string
	Signature []byte
}

// Present: the agent sent a proof (in whole or in part). A half-sent proof is
// verified, and fails, rather than read as "no proof".
func (p RenewalProof) Present() bool { return p.CertPEM != "" || len(p.Signature) > 0 }

// ErrRenewalProofRequired: the renewal carried no proof, and this agent (or the
// whole fleet, RENEWAL_PROOF=required) must send one. It wraps
// ErrInvalidEnrollmentToken so every layer refuses it the way it refuses a bad
// token (403 from the signer, PermissionDenied to the agent).
var ErrRenewalProofRequired = fmt.Errorf("%w: この端末の証明書の更新には、いまの鍵による所持証明が要ります", ErrInvalidEnrollmentToken)

// ErrRenewalProofInvalid: a proof was sent and did not verify.
var ErrRenewalProofInvalid = fmt.Errorf("%w: 証明書の更新の所持証明を確かめられません", ErrInvalidEnrollmentToken)

// renewalProofDomain separates these signatures from anything else the agent's
// key ever signs (the TLS handshake signs other structures, never this prefix).
const renewalProofDomain = "edr-renew-v1"

// RenewalProofMessage is what the agent signs. Binding the token makes a
// proof single-use (the token is consumed); binding the new CSR stops a proof
// from being attached to a key the agent did not ask for.
func RenewalProofMessage(agentID, renewalToken string, csrDER []byte) []byte {
	tok := sha256.Sum256([]byte(renewalToken))
	csr := sha256.Sum256(csrDER)
	return []byte(renewalProofDomain + "\n" + agentID + "\n" + hex.EncodeToString(tok[:]) + "\n" + hex.EncodeToString(csr[:]))
}

// renewalProofRequiredFleetWide: RENEWAL_PROOF=required refuses every renewal
// without a proof. The default ("optional") accepts them, counted, so that
// agents released before the proof keep renewing; each agent is ratcheted
// individually the first time it sends one (agent_renewal_proof_required).
func renewalProofRequiredFleetWide() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("RENEWAL_PROOF")), "required")
}

// renewalTarget is the agent row a renewal token points at, read without
// consuming the token (a refused proof must not burn the legitimate agent's
// token).
type renewalTarget struct {
	agentID       string
	pins          []string // cert_pubkey_sha256 and _prev, those recorded
	proofRequired bool
}

func (s *AgentStore) lookupRenewalTarget(ctx context.Context, token string) (*renewalTarget, error) {
	var t renewalTarget
	var cur, prev *string
	err := s.pool.QueryRow(ctx, `
		SELECT a.id::text, a.cert_pubkey_sha256, a.cert_pubkey_sha256_prev,
		       EXISTS (SELECT 1 FROM agent_renewal_proof_required r WHERE r.agent_id = a.id)
		  FROM agents a
		 WHERE cert_renewal_token = $1
		   AND cert_renewal_expires > NOW()
		 ORDER BY cert_renewal_expires
		 LIMIT 1`, token).Scan(&t.agentID, &cur, &prev, &t.proofRequired)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: 無効または期限切れの更新トークンです", ErrInvalidEnrollmentToken)
	}
	if err != nil {
		return nil, fmt.Errorf("renewal token DB error: %w", err)
	}
	for _, p := range []*string{cur, prev} {
		if p != nil && *p != "" {
			t.pins = append(t.pins, *p)
		}
	}
	return &t, nil
}

// checkRenewalProof decides a renewal before its token is consumed: verifies a
// proof when one came, refuses a missing one when this agent or the fleet
// requires it, and otherwise lets a legacy renewal through, counted.
// It returns whether a proof was verified.
func (s *AgentStore) checkRenewalProof(ctx context.Context, roots *x509.CertPool, token, csrPEM string, proof RenewalProof) (*renewalTarget, bool, error) {
	t, err := s.lookupRenewalTarget(ctx, token)
	if err != nil {
		return nil, false, err
	}
	if !proof.Present() {
		if t.proofRequired || renewalProofRequiredFleetWide() {
			metrics.CertRenewals.WithLabelValues("refused").Inc()
			slog.Warn("所持証明の無い証明書の更新を断りました",
				"agent_id", t.agentID, "agent_ratcheted", t.proofRequired, "fleet_required", renewalProofRequiredFleetWide())
			return nil, false, ErrRenewalProofRequired
		}
		metrics.CertRenewals.WithLabelValues("absent").Inc()
		slog.Warn("所持証明の無い証明書の更新を受け付けました（古いエージェント）。"+
			"全端末が対応した版になったら RENEWAL_PROOF=required にすること", "agent_id", t.agentID)
		return t, false, nil
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return nil, false, fmt.Errorf("CSRのデコードに失敗しました")
	}
	if err := verifyRenewalProof(roots, t.agentID, token, block.Bytes, proof, t.pins, time.Now()); err != nil {
		metrics.CertRenewals.WithLabelValues("refused").Inc()
		slog.Warn("証明書の更新の所持証明を確かめられず、断りました", "agent_id", t.agentID, "error", err)
		return nil, false, fmt.Errorf("%w: %v", ErrRenewalProofInvalid, err)
	}
	metrics.CertRenewals.WithLabelValues("verified").Inc()
	return t, true, nil
}

// verifyRenewalProof checks, in order: the certificate is one our CA issued
// for client auth, its CN is the agent the token belongs to, its key is the
// one recorded for that agent (current or previous — when any is recorded),
// and the signature over RenewalProofMessage verifies with that key.
// agentCARoots is every CA certificate in ca.crt, not only the one that signs.
// ingestion trusts the whole file (AppendCertsFromPEM), so during a CA rotation
// with old and new bundled, agents still holding an old-CA certificate connect
// — and must be able to renew with a proof here too.
func agentCARoots(ca *agentCA) *x509.CertPool {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.certPEM) {
		roots.AddCert(ca.cert)
	}
	return roots
}

func verifyRenewalProof(roots *x509.CertPool, agentID, token string, csrDER []byte, p RenewalProof, pins []string, now time.Time) error {
	if p.CertPEM == "" || len(p.Signature) == 0 {
		return errors.New("証明書と署名の両方が要ります")
	}
	block, _ := pem.Decode([]byte(p.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("いまの証明書が PEM ではありません")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("いまの証明書を読めません: %w", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("いまの証明書がこの CA の発行したものではありません: %w", err)
	}
	if leaf.Subject.CommonName != agentID {
		return fmt.Errorf("いまの証明書（CN %q）は更新トークンの端末 %q のものではありません", leaf.Subject.CommonName, agentID)
	}
	if len(pins) > 0 {
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		got := hex.EncodeToString(sum[:])
		var ok bool
		for _, pin := range pins {
			ok = ok || pin == got
		}
		if !ok {
			return errors.New("いまの証明書の鍵が、この端末に記録された鍵と違います")
		}
	}
	msg := RenewalProofMessage(agentID, token, csrDER)
	digest := sha256.Sum256(msg)
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], p.Signature)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest[:], p.Signature) {
			err = errors.New("ECDSA の署名が合いません")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, msg, p.Signature) {
			err = errors.New("Ed25519 の署名が合いません")
		}
	default:
		err = fmt.Errorf("扱えない鍵の種類です: %T", leaf.PublicKey)
	}
	if err != nil {
		return fmt.Errorf("所持証明の署名を確かめられません: %w", err)
	}
	return nil
}

// markRenewalProofRequired ratchets an agent once it has renewed with a
// verified proof: from then on, a renewal without one is refused for it.
//
// **印は agents の列ではなく別の表に置く**（migration 566）。edr_ingest は agents の
// 行を消して同じ ID で入れ直せるので、列に置くと既定値に戻せてしまう。この表は
// 署名口（api）だけが書き、edr_ingest・edr_detect には何も許していない。
func (s *AgentStore) markRenewalProofRequired(ctx context.Context, agentID string) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO agent_renewal_proof_required (agent_id) VALUES ($1::uuid) ON CONFLICT (agent_id) DO NOTHING`, agentID)
	return err
}
