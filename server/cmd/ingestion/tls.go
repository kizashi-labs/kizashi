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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/casigner"
	"github.com/edr-platform/server/internal/cert"
	"github.com/edr-platform/server/internal/ingestion"
)

// caSigner is what ingestionTLSConfig needs from the api's signer
// (casigner.Client); tests substitute it.
type caSigner interface {
	CACert(ctx context.Context) (string, error)
	SignServerCSR(ctx context.Context, csrPEM string) (certPEM, caPEM string, err error)
}

// signerStartupWait bounds how long startup waits for the api's signer (the
// api may still be starting). After that ingestion exits and compose restarts it.
var signerStartupWait = 2 * time.Minute

// ingestionTLSConfig builds the listener's TLS config from the environment.
//
// **CA の秘密鍵は読まない。** 鍵は api だけが持ち、署名は api の署名口
// （internal/casigner）に依頼する。以前は CA の秘密鍵ファイルを読んで自分でサーバ証明書を
// 発行していたので、乗っ取られた ingestion は取り込み口のサーバ証明書を
// いくらでも作れた（端末はサーバを ca.crt だけで検証する）。
//
//   - CA_CERT_FILE: エージェントのクライアント証明書を検証する CA。**空なら
//     署名口から受け取る**（compose ではこちら。ingestion には証明書の
//     ボリュームを載せない）。
//   - TLS_CERT_FILE / TLS_KEY_FILE: サーバ証明書。**空なら鍵をここで作り、
//     INGESTION_TLS_HOSTS（カンマ区切りのホスト名/IP）宛ての CSR を署名口に
//     送る。** api は自分の INGESTION_TLS_HOSTS に無い名前を断るので、両方に
//     同じ値を渡すこと。置くなら同じ CA から発行したものでなければならない
//     （違えば起動時に警告する）。
//
// ClientAuth は ingestion.ClientAuth（証明書が出されたら検証）で、Enroll 以外の
// RPC に証明書を課すのはインターセプタ（Server.SetRequireClientCert）。
func ingestionTLSConfig(ctx context.Context, signer caSigner) (*tls.Config, error) {
	var caPEM []byte
	caSource := "CA 署名口"
	if caCertFile := getEnv("CA_CERT_FILE", ""); caCertFile != "" {
		// #nosec G304 -- CA_CERT_FILE は運用者が compose / 環境変数で指定するパス。
		b, err := os.ReadFile(caCertFile)
		if err != nil {
			return nil, fmt.Errorf("CA証明書の読み込み: %w", err)
		}
		caPEM, caSource = b, caCertFile
	} else {
		var s string
		err := waitForSigner(ctx, func() (err error) {
			s, err = signer.CACert(ctx)
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("CA証明書を署名口から受け取れません: %w", err)
		}
		caPEM = []byte(s)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("CA証明書のパースに失敗しました: %s", caSource)
	}

	var serverCert tls.Certificate
	var err error
	if certFile := getEnv("TLS_CERT_FILE", ""); certFile != "" {
		serverCert, err = tls.LoadX509KeyPair(certFile, mustEnv("TLS_KEY_FILE"))
		if err != nil {
			return nil, fmt.Errorf("TLS証明書の読み込み: %w", err)
		}
		if err := verifiesAgainst(serverCert, caPool); err != nil {
			slog.Warn("TLS_CERT_FILE がエージェントの CA から発行されていません。"+
				"エージェントはサーバを ca.crt で検証するため、接続も登録もできません。"+
				"TLS_CERT_FILE を空にすれば同じ CA から自動発行します",
				"cert", certFile, "error", err)
		}
	} else {
		hosts, err := cert.ParseTLSHosts(getEnv("INGESTION_TLS_HOSTS", ""))
		if err != nil {
			return nil, err
		}
		if len(hosts) == 0 {
			return nil, fmt.Errorf("TLS_CERT_FILE が空のときは INGESTION_TLS_HOSTS " +
				"（エージェントが接続に使うホスト名/IP、カンマ区切り）が必要です")
		}
		if onlyLoopback(hosts) {
			// .env.example の既定（localhost,127.0.0.1）のまま。手元の検証では
			// 繋がるが、他のホストの端末はサーバ証明書の名前検証で落ちる（台帳 P1-13）。
			slog.Warn("INGESTION_TLS_HOSTS がループバックだけです。他のホストのエージェントは"+
				"サーバ証明書の名前が合わず繋がりません。エージェントが SERVER_URL で使う"+
				"ホスト名/IP を足してください", "hosts", hosts)
		}
		serverCert, err = requestServerCert(ctx, signer, hosts)
		if err != nil {
			return nil, err
		}
		if err := verifiesAgainst(serverCert, caPool); err != nil {
			return nil, fmt.Errorf("署名口が発行したサーバ証明書がエージェントの CA で検証できません: %w", err)
		}
		slog.Info("サーバ証明書を CA 署名口から受け取りました", "hosts", hosts)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caPool,
		ClientAuth:   ingestion.ClientAuth,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// requestServerCert makes the server key here (it never leaves ingestion) and
// has the signer certify it for hosts.
func requestServerCert(ctx context.Context, signer caSigner, hosts []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("サーバ鍵の生成に失敗しました: %w", err)
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: hosts[0]}}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("CSR の作成に失敗しました: %w", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))

	var certPEM string
	err = waitForSigner(ctx, func() (err error) {
		certPEM, _, err = signer.SignServerCSR(ctx, csrPEM)
		return err
	})
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("サーバ証明書を署名口から受け取れません: %w", err)
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return tls.Certificate{}, fmt.Errorf("署名口の応答が証明書の PEM ではありません")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("署名口が返したサーバ証明書を読めません: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key, Leaf: leaf}, nil
}

// waitForSigner retries fn while the signer is unreachable (the api starts
// alongside ingestion), up to signerStartupWait. Any other error is final.
func waitForSigner(ctx context.Context, fn func() error) error {
	deadline := time.Now().Add(signerStartupWait)
	wait := time.Second
	for {
		err := fn()
		if err == nil || !errors.Is(err, casigner.ErrUnavailable) || time.Now().After(deadline) {
			return err
		}
		slog.Info("CA 署名口（api）を待っています", "error", err, "retry_in", wait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		if wait < 10*time.Second {
			wait *= 2
		}
	}
}

func verifiesAgainst(c tls.Certificate, roots *x509.CertPool) error {
	if len(c.Certificate) == 0 {
		return fmt.Errorf("証明書が空です")
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return err
	}
	inter := x509.NewCertPool()
	for _, der := range c.Certificate[1:] {
		if ic, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(ic)
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

// onlyLoopback は、証明書に入れる名前がループバックだけかを返す。
func onlyLoopback(hosts []string) bool {
	if len(hosts) == 0 {
		return false
	}
	for _, h := range hosts {
		if strings.EqualFold(h, "localhost") {
			continue
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			continue
		}
		return false
	}
	return true
}
