// Package casigner is the only way ingestion gets anything signed by the agent CA.
//
// **CA の秘密鍵は api だけが持つ。** 以前は ingestion（インターネットに面した
// 9091 番）が ca.key をマウントして自分で署名していた。ingestion が乗っ取られると
// 鍵を持ち出され、任意の端末の証明書だけでなく、**取り込み口のサーバ証明書**
// （端末はサーバを ca.crt だけで検証するので、中間者になってコマンドを偽装できる）
// や下位 CA まで作れた。追い出した後も、CA を入れ替えて全端末を登録し直すまで
// 被害が続く。
//
// 今は api が内部ネットワークにだけ署名口を開き（8080 とは別の待ち受け、
// ホストには公開しない）、ingestion は依頼するだけにする。署名口ができるのは次の
// 2 つに限られる:
//
//   - 端末証明書: clientAuth のみ、CN は UUID、登録トークンか更新トークンと、
//     その ID に記録された鍵を DB で確かめてから（store.SignCSRWithCA）
//   - 取り込み口のサーバ証明書: serverAuth のみ、SAN は api 側の
//     INGESTION_TLS_HOSTS に書かれたものだけ
//
// 依頼は共有鍵（CA_SIGNER_TOKEN、既定では api が作ってボリュームで ingestion に
// 渡すファイル）で認証する。ingestion が乗っ取られれば共有鍵も取られるが、
// 取れるのは上の 2 つを「乗っ取っている間だけ」で、鍵そのものは出ていかない。
package casigner

import (
	"errors"
	"time"
)

const (
	// DefaultAddr is where the api listens for signing requests. It must not be
	// published to the host (compose: no `ports:` entry; the contract test
	// checks it).
	DefaultAddr = ":8092"
	// DefaultURL is how ingestion reaches it inside the compose network.
	DefaultURL = "http://api:8092"
	// DefaultTokenFile is the shared secret's file, on a volume that only the
	// api (read-write) and ingestion (read-only) mount.
	DefaultTokenFile = "/run/edr-signer/token"

	pathAgentCert  = "/v1/agent-certs"
	pathServerCert = "/v1/server-certs"
	pathCACert     = "/v1/ca-cert"

	// ServerCertValidity bounds the ingestion server certificate. ingestion
	// asks for a new one on every start.
	ServerCertValidity = 365 * 24 * time.Hour

	maxBody = 64 << 10
)

// ErrUnavailable: the signer could not be reached (or answered 502/503/504).
// Enroll reports it as codes.Unavailable so the agent retries instead of
// discarding its token.
var ErrUnavailable = errors.New("CA の署名口に届きません")

// ErrForbiddenHost: a server certificate was asked for a name that is not in
// the api's INGESTION_TLS_HOSTS.
var ErrForbiddenHost = errors.New("INGESTION_TLS_HOSTS に無い名前のサーバ証明書は発行しません")

type agentCertRequest struct {
	EnrollToken string `json:"enroll_token"`
	AgentID     string `json:"agent_id"`
	CSR         string `json:"csr"`
	// 更新のときだけ。端末のいまの証明書と、いまの鍵による署名（store.RenewalProof）。
	RenewalCert  string `json:"renewal_cert,omitempty"`
	RenewalProof []byte `json:"renewal_proof,omitempty"`
}

type agentCertResponse struct {
	Certificate   string `json:"certificate"`
	CACertificate string `json:"ca_certificate"`
	AgentID       string `json:"agent_id"`
}

type serverCertRequest struct {
	CSR string `json:"csr"`
}

type serverCertResponse struct {
	Certificate   string `json:"certificate"`
	CACertificate string `json:"ca_certificate"`
}

type errorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

const (
	codeInvalidToken  = "invalid_token"
	codeKeyMismatch   = "key_mismatch"
	codeForbiddenHost = "forbidden_host"
	codeBadRequest    = "bad_request"
	codeInternal      = "internal"
)
