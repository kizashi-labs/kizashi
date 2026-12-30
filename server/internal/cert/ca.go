// Package cert manages a self-signed CA for agent mTLS enrollment.
package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// CAManager manages a self-signed CA for agent mTLS enrollment.
// In production, replace with your PKI solution.
type CAManager struct {
	caCert   *x509.Certificate
	caKey    crypto.PrivateKey
	caPEM    []byte
	caKeyPEM []byte
}

// NewCAManager creates or loads a CA from PEM files at certDir.
// If files don't exist, generates a new 4096-bit RSA CA cert valid 10 years.
func NewCAManager(certDir string) (*CAManager, error) {
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return nil, fmt.Errorf("CA証明書ディレクトリの作成に失敗しました: %w", err)
	}

	certPath := filepath.Join(certDir, "ca.crt")
	keyPath := filepath.Join(certDir, "ca.key")

	// Try to load existing CA files.
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)

	if certErr == nil && keyErr == nil {
		return ParseCA(certPEM, keyPEM)
	}
	// **「無い」以外の理由で読めないときは作り直さない。** 権限で読めない CA を
	// 新しい CA で置き換えると、既に配った全端末の証明書が検証できなくなる。
	// api を非 root（uid 10001）へ移したとき（見直し B8）、root 0600 の ca.key が
	// 読めない配備はここに来る。書き込みも同じ理由で失敗するはずだが、それに
	// 頼らず、読めない理由をそのまま返す。
	for _, e := range []error{certErr, keyErr} {
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return nil, fmt.Errorf("CA を読めません（作り直しません。所有者と権限を確かめてください）: %w", e)
		}
	}

	// Generate new CA.
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, fmt.Errorf("CA秘密鍵の生成に失敗しました: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("シリアル番号の生成に失敗しました: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "EDR Platform CA",
			Organization: []string{"EDR Platform"},
		},
		NotBefore:             time.Now().Add(-1 * time.Minute),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("CA証明書の生成に失敗しました: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("生成されたCA証明書の解析に失敗しました: %w", err)
	}

	// Encode to PEM.
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("CA秘密鍵のエンコードに失敗しました: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	// Persist to disk.
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return nil, fmt.Errorf("CA証明書の保存に失敗しました: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, fmt.Errorf("CA秘密鍵の保存に失敗しました: %w", err)
	}

	return &CAManager{
		caCert:   cert,
		caKey:    key,
		caPEM:    certPEM,
		caKeyPEM: keyPEM,
	}, nil
}

// ParseCA loads an existing CA from its certificate and private key PEM.
func ParseCA(certPEM, keyPEM []byte) (*CAManager, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("CA証明書PEMの解析に失敗しました")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("CA証明書の解析に失敗しました: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("CA秘密鍵PEMの解析に失敗しました")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		// Try PKCS1 as fallback.
		rsaKey, err2 := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if err2 != nil {
			return nil, fmt.Errorf("CA秘密鍵の解析に失敗しました: %w", err)
		}
		key = rsaKey
	}

	return &CAManager{
		caCert:   cert,
		caKey:    key,
		caPEM:    certPEM,
		caKeyPEM: keyPEM,
	}, nil
}

// IssueServerCert issues a TLS server certificate for hosts (DNS names or IP
// addresses), signed by this CA, held in memory only.
//
// ingestion のサーバ証明書は、**エージェントが持っている CA（Enroll の応答と
// インストーラが配る ca.crt）で検証できなければならない。** 以前は
// TLS_CERT_FILE を運用者が別に用意する前提で、その作り方はどこにも書かれて
// いなかった。別の CA の証明書を置くと、エージェントは接続も登録もできない。
// TLS_CERT_FILE を空にすれば、ingestion が起動のたびに同じ CA から発行する。
func (m *CAManager) IssueServerCert(hosts []string, validity time.Duration) (tls.Certificate, error) {
	if len(hosts) == 0 {
		return tls.Certificate{}, fmt.Errorf("サーバ証明書のホスト名が指定されていません")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("サーバ鍵の生成に失敗しました: %w", err)
	}
	template, err := serverCertTemplate(hosts, validity)
	if err != nil {
		return tls.Certificate{}, err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, m.caCert, &key.PublicKey, m.caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("サーバ証明書の署名に失敗しました: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("サーバ証明書の解析に失敗しました: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// CAPem returns the CA certificate PEM for agents to trust.
func (m *CAManager) CAPem() []byte {
	return m.caPEM
}

// TLSConfig returns a *tls.Config requiring client certs signed by this CA.
func (m *CAManager) TLSConfig() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(m.caCert)
	return &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
		MinVersion: tls.VersionTLS12,
	}
}
