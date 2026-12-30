package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// ★ サーバ証明書に IP SAN が無いと、エージェントは接続できません。
//
// `deploy/scripts/server-setup.sh` は長らく `-subj "/CN=$EDR_DOMAIN/..."` だけで
// サーバ証明書を作っていました（2026-12-10 に証明書を作るのをやめた。台帳 P4-26）。**SAN がありません。** エージェントは
// `RootCAs` を設定した完全検証で、しかも**IP で接続します**
// (`[server] url = "203.0.113.10"`)。Go の crypto/x509 は CommonName を
// ホスト名として見ないので、この証明書では必ず落ちます。
//
// **つまり TLS を有効にした瞬間に全端末が繋がらなくなります。** 検証 EC2 で
// `TLS_ENABLED: "false"` が入っているのは、おそらくこれを踏んだ結果です
// （certs ボリュームには ca.crt / ca.key しかなく、server.crt は作られていません）。
//
// この検査は「主張」ではなく**実際にハンドシェイクして**確かめます。
func TestAServerCertificateWithoutIPSANIsRejected(t *testing.T) {
	ca, caKey := newTestCA(t)

	t.Run("CN だけ（SAN なし）は落ちる", func(t *testing.T) {
		leaf, key := signLeaf(t, ca, caKey, "127.0.0.1", nil, nil)
		err := handshake(t, ca, leaf, key, "127.0.0.1")
		if err == nil {
			t.Fatal("SAN の無い証明書で接続できています。**この検査が壊れています**")
		}
		// 理由まで見ます。別の理由で落ちていたら、この検査は SAN を見ていません。
		if !strings.Contains(err.Error(), "SAN") && !strings.Contains(err.Error(), "not authorized") {
			t.Errorf("落ちた理由が SAN ではありません: %v", err)
		}
	})

	t.Run("IP SAN があれば通る", func(t *testing.T) {
		leaf, key := signLeaf(t, ca, caKey, "edr.example", nil, []net.IP{net.ParseIP("127.0.0.1")})
		if err := handshake(t, ca, leaf, key, "127.0.0.1"); err != nil {
			t.Errorf("IP SAN があるのに落ちています: %v", err)
		}
	})

	t.Run("DNS SAN だけでは IP 接続に効かない", func(t *testing.T) {
		leaf, key := signLeaf(t, ca, caKey, "edr.example", []string{"edr.example"}, nil)
		if err := handshake(t, ca, leaf, key, "127.0.0.1"); err == nil {
			t.Error("DNS SAN だけで IP 接続が通っています。**IP SAN が要ります**")
		}
	})
}

func newTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "EDR Platform CA", Organization: []string{"EDR Platform"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

// signLeaf は CA でサーバ証明書に署名します。dnsNames / ips が nil なら SAN 無し
// ——「CN だけの証明書」を再現します。
func signLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey,
	cn string, dnsNames []string, ips []net.IP) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"EDR Platform"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, key
}

// handshake は、エージェントと同じ検証条件（RootCAs / TLS1.3 / ServerName は
// 接続先そのまま）で実際に TLS ハンドシェイクします。
func handshake(t *testing.T, ca, leaf *x509.Certificate, key *ecdsa.PrivateKey, dialName string) error {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		// ハンドシェイクを進めるために 1 バイト読む。結果は使いません。
		_ = c.(*tls.Conn).Handshake()
		_ = c.Close()
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", net.JoinHostPort(dialName, port), &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}
