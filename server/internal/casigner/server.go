package casigner

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/edr-platform/server/internal/cert"
	"github.com/edr-platform/server/internal/store"
)

// AgentSignFunc signs an agent CSR after checking the token (store.SignCSRWithCA).
type AgentSignFunc func(ctx context.Context, enrollToken, proposedAgentID, csrPEM string, proof store.RenewalProof) (signedCert, caCert, agentID string, err error)

// CALoadFunc returns the agent CA (store.LoadAgentCA).
type CALoadFunc func() (caCert *x509.Certificate, caKey any, caPEM []byte, err error)

// StoreSigner wires AgentSignFunc to the agent store with the CA files given.
// Signing reads and writes agents rows of every tenant, so it acts as the
// system (the same as ingestion's own context did).
func StoreSigner(as *store.AgentStore, caCertFile, caKeyFile string) AgentSignFunc {
	return func(ctx context.Context, enrollToken, proposedAgentID, csrPEM string, proof store.RenewalProof) (string, string, string, error) {
		return as.SignCSRWithCA(store.WithSystemAccess(ctx), caCertFile, caKeyFile, enrollToken, proposedAgentID, csrPEM, proof)
	}
}

// StoreCALoader wires CALoadFunc to the same cached CA files.
func StoreCALoader(caCertFile, caKeyFile string) CALoadFunc {
	return func() (*x509.Certificate, any, []byte, error) {
		return store.LoadAgentCA(caCertFile, caKeyFile)
	}
}

// Server is the api side: it holds the CA, ingestion only asks.
type Server struct {
	tokenSum     [32]byte
	signAgent    AgentSignFunc
	loadCA       CALoadFunc
	allowedHosts map[string]bool
}

// NewServer builds the signer. allowedHosts are the only SANs a server
// certificate may carry (the api's INGESTION_TLS_HOSTS, already parsed); empty
// means no server certificate is issued at all.
func NewServer(token string, signAgent AgentSignFunc, loadCA CALoadFunc, allowedHosts []string) (*Server, error) {
	if err := validToken(token); err != nil {
		return nil, err
	}
	s := &Server{
		tokenSum:     sha256.Sum256([]byte(token)),
		signAgent:    signAgent,
		loadCA:       loadCA,
		allowedHosts: map[string]bool{},
	}
	for _, h := range allowedHosts {
		s.allowedHosts[h] = true
	}
	return s, nil
}

// Handler serves the three signer endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+pathAgentCert, s.authed(s.handleAgentCert))
	mux.HandleFunc("POST "+pathServerCert, s.authed(s.handleServerCert))
	mux.HandleFunc("GET "+pathCACert, s.authed(s.handleCACert))
	return mux
}

func (s *Server) authed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(got))
		if !ok || subtle.ConstantTimeCompare(sum[:], s.tokenSum[:]) != 1 {
			slog.Warn("CA 署名口: 共有鍵の合わない依頼を断りました", "remote", r.RemoteAddr, "path", r.URL.Path)
			writeError(w, http.StatusUnauthorized, codeBadRequest, "unauthorized")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next(w, r)
	}
}

func (s *Server) handleAgentCert(w http.ResponseWriter, r *http.Request) {
	var req agentCertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CSR == "" {
		writeError(w, http.StatusBadRequest, codeBadRequest, "csr が必要です")
		return
	}
	certPEM, caPEM, agentID, err := s.signAgent(r.Context(), req.EnrollToken, req.AgentID, req.CSR,
		store.RenewalProof{CertPEM: req.RenewalCert, Signature: req.RenewalProof})
	renewal := strings.HasPrefix(req.EnrollToken, "renew:")
	switch {
	case err == nil:
	case errors.Is(err, store.ErrInvalidEnrollmentToken):
		writeError(w, http.StatusForbidden, codeInvalidToken, err.Error())
		return
	case errors.Is(err, store.ErrAgentKeyMismatch):
		slog.Warn("CA 署名口: 別の鍵で発行済みの端末 ID への署名依頼を断りました",
			"agent_id", req.AgentID, "remote", r.RemoteAddr)
		writeError(w, http.StatusForbidden, codeKeyMismatch, err.Error())
		return
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, err.Error())
		return
	}
	// 発行の記録はここに 1 行ずつ残す。ingestion 側のログは乗っ取られれば
	// 消せるが、api のログは ingestion からは触れない。
	slog.Info("CA 署名口: 端末証明書を発行しました", "agent_id", agentID, "renewal", renewal, "remote", r.RemoteAddr)
	writeJSON(w, http.StatusOK, agentCertResponse{Certificate: certPEM, CACertificate: caPEM, AgentID: agentID})
}

func (s *Server) handleServerCert(w http.ResponseWriter, r *http.Request) {
	var req serverCertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CSR == "" {
		writeError(w, http.StatusBadRequest, codeBadRequest, "csr が必要です")
		return
	}
	block, _ := pem.Decode([]byte(req.CSR))
	if block == nil {
		writeError(w, http.StatusBadRequest, codeBadRequest, "CSR が PEM ではありません")
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, codeBadRequest, "CSR を読めません: "+err.Error())
		return
	}
	hosts := cert.CSRHosts(csr)
	if len(hosts) == 0 {
		writeError(w, http.StatusBadRequest, codeBadRequest, "CSR に SAN がありません")
		return
	}
	for _, h := range hosts {
		if !s.allowedHosts[h] {
			slog.Warn("CA 署名口: INGESTION_TLS_HOSTS に無い名前のサーバ証明書を断りました",
				"host", h, "remote", r.RemoteAddr)
			writeError(w, http.StatusForbidden, codeForbiddenHost,
				fmt.Sprintf("%q は api の INGESTION_TLS_HOSTS にありません", h))
			return
		}
	}
	caCert, caKey, caPEM, err := s.loadCA()
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, err.Error())
		return
	}
	der, err := cert.SignServerCSR(caCert, caKey, csr, ServerCertValidity)
	if err != nil {
		writeError(w, http.StatusBadRequest, codeBadRequest, err.Error())
		return
	}
	slog.Info("CA 署名口: 取り込み口のサーバ証明書を発行しました", "hosts", hosts, "remote", r.RemoteAddr)
	writeJSON(w, http.StatusOK, serverCertResponse{
		Certificate:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CACertificate: string(caPEM),
	})
}

func (s *Server) handleCACert(w http.ResponseWriter, _ *http.Request) {
	_, _, caPEM, err := s.loadCA()
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	_, _ = w.Write(caPEM)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorResponse{Error: msg, Code: code})
}
