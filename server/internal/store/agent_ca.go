package store

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"sync"
)

// agentCA is the CA SignCSR signs agent certificates with, parsed.
type agentCA struct {
	cert    *x509.Certificate
	key     any
	certPEM []byte
}

// agentCACache keeps the parsed CA between enrollments.
//
// **以前は Enroll のたびに ca.crt と ca.key をディスクから読み、解析していた。**
// mTLS 構成では Enroll だけが証明書なしで呼べるので、呼ばれるたびに秘密鍵の
// ファイルを開く処理が、誰からでも起動できた（#1291 レビュー 13）。
//
// 今は解析済みの CA を持ち、署名のたびには 2 つのファイルを stat するだけに
// する。ファイルが差し替わったとき（同じファイルでなくなった、更新時刻か
// サイズが変わった）だけ読み直すので、CA を入れ替えても再起動は要らない。
// 読めなかった・解析できなかった結果は持たない（直したら次の呼び出しで効く）。
type agentCACache struct {
	mu       sync.Mutex
	certPath string
	keyPath  string
	certStat os.FileInfo
	keyStat  os.FileInfo
	ca       *agentCA

	readFile func(string) ([]byte, error) // tests count reads
}

var sharedAgentCA = &agentCACache{readFile: os.ReadFile}

func (c *agentCACache) load(certPath, keyPath string) (*agentCA, error) {
	certStat, err := os.Stat(certPath)
	if err != nil {
		return nil, fmt.Errorf("CA証明書の読み込みに失敗しました: %w", err)
	}
	keyStat, err := os.Stat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("CA秘密鍵の読み込みに失敗しました: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ca != nil && c.certPath == certPath && c.keyPath == keyPath &&
		sameFile(c.certStat, certStat) && sameFile(c.keyStat, keyStat) {
		return c.ca, nil
	}

	ca, err := parseAgentCA(c.readFile, certPath, keyPath)
	if err != nil {
		return nil, err
	}
	c.certPath, c.keyPath = certPath, keyPath
	c.certStat, c.keyStat = certStat, keyStat
	c.ca = ca
	return ca, nil
}

// sameFile: the same file (inode, so an atomic rename over it counts as a
// change) with the same modification time and size.
func sameFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

func parseAgentCA(readFile func(string) ([]byte, error), certPath, keyPath string) (*agentCA, error) {
	certPEM, err := readFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("CA証明書の読み込みに失敗しました: %w", err)
	}
	keyPEM, err := readFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("CA秘密鍵の読み込みに失敗しました: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("CA証明書のデコードに失敗しました")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("CA証明書のパースに失敗しました: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("CA秘密鍵のデコードに失敗しました")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		// Try PKCS1 format
		key, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, fmt.Errorf("CA秘密鍵のパースに失敗しました: %w", err)
		}
	}
	return &agentCA{cert: cert, key: key, certPEM: certPEM}, nil
}

// LoadAgentCA returns the agent CA (certificate, private key, certificate
// PEM) through the same cache SignCSR uses, for the api's signer to issue the
// ingestion server certificate with.
func LoadAgentCA(certPath, keyPath string) (*x509.Certificate, any, []byte, error) {
	ca, err := sharedAgentCA.load(certPath, keyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	return ca.cert, ca.key, ca.certPEM, nil
}
