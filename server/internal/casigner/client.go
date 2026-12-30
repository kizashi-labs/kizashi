package casigner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// Client is the ingestion side. It never sees the CA key.
type Client struct {
	baseURL string
	token   func() (string, error)
	http    *http.Client
}

// NewClient asks the signer at baseURL, authenticating with token().
func NewClient(baseURL string, token func() (string, error)) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 15 * time.Second},
	}
}

// NewClientFromEnv: CA_SIGNER_URL (default DefaultURL), and the shared secret
// from CA_SIGNER_TOKEN or else the file CA_SIGNER_TOKEN_FILE (default
// DefaultTokenFile). The file is read on first use, not here: the api creates
// it, and ingestion may start first.
func NewClientFromEnv() *Client {
	url := os.Getenv("CA_SIGNER_URL")
	if url == "" {
		url = DefaultURL
	}
	return NewClient(url, TokenFromEnv())
}

// SignAgentCSR asks for an agent certificate. Its results are store.SignCSR's.
//
// A refused token comes back wrapping store.ErrInvalidEnrollmentToken, and a
// key that does not match the ID's record wrapping store.ErrAgentKeyMismatch,
// so Enroll maps them exactly as when it signed by itself.
func (c *Client) SignAgentCSR(ctx context.Context, enrollToken, proposedAgentID, csrPEM string, proof store.RenewalProof) (signedCert, caCert, agentID string, err error) {
	var resp agentCertResponse
	if err := c.post(ctx, pathAgentCert, agentCertRequest{
		EnrollToken: enrollToken, AgentID: proposedAgentID, CSR: csrPEM,
		RenewalCert: proof.CertPEM, RenewalProof: proof.Signature,
	}, &resp); err != nil {
		return "", "", "", err
	}
	return resp.Certificate, resp.CACertificate, resp.AgentID, nil
}

// SignServerCSR asks for the ingestion server certificate.
func (c *Client) SignServerCSR(ctx context.Context, csrPEM string) (certPEM, caPEM string, err error) {
	var resp serverCertResponse
	if err := c.post(ctx, pathServerCert, serverCertRequest{CSR: csrPEM}, &resp); err != nil {
		return "", "", err
	}
	return resp.Certificate, resp.CACertificate, nil
}

// CACert returns the agent CA certificate (PEM).
func (c *Client) CACert(ctx context.Context) (string, error) {
	req, err := c.request(ctx, http.MethodGet, pathCACert, nil)
	if err != nil {
		return "", err
	}
	body, err := c.do(req)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func (c *Client) post(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := c.request(ctx, http.MethodPost, path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	body, err := c.do(req)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("CA 署名口の応答を読めません: %w", err)
	}
	return nil
}

func (c *Client) request(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	token, err := c.token()
	if err != nil {
		// 共有鍵のファイルは api が作る。まだ無いのは api が上がっていないとき。
		return nil, fmt.Errorf("%w: 共有鍵を読めません: %v", ErrUnavailable, err)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return req, nil
}

func (c *Client) do(req *http.Request) ([]byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if resp.StatusCode == http.StatusOK {
		return body, nil
	}
	var e errorResponse
	_ = json.Unmarshal(body, &e)
	msg := e.Error
	if msg == "" {
		msg = strings.TrimSpace(string(body))
	}
	switch {
	case e.Code == codeInvalidToken:
		return nil, fmt.Errorf("%w: %s", store.ErrInvalidEnrollmentToken, msg)
	case e.Code == codeKeyMismatch:
		return nil, fmt.Errorf("%w: %s", store.ErrAgentKeyMismatch, msg)
	case e.Code == codeForbiddenHost:
		return nil, fmt.Errorf("%w: %s", ErrForbiddenHost, msg)
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("CA 署名口が共有鍵を受け付けません（api と ingestion の CA_SIGNER_TOKEN が食い違っています）")
	case resp.StatusCode == http.StatusBadGateway, resp.StatusCode == http.StatusServiceUnavailable,
		resp.StatusCode == http.StatusGatewayTimeout:
		return nil, fmt.Errorf("%w: HTTP %d", ErrUnavailable, resp.StatusCode)
	default:
		return nil, fmt.Errorf("CA 署名口が断りました（HTTP %d）: %s", resp.StatusCode, msg)
	}
}
