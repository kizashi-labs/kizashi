package cert

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"time"
)

// serverCertTemplate is the shape of every ingestion server certificate:
// serverAuth only, never a CA, SANs from hosts (IP or DNS).
func serverCertTemplate(hosts []string, validity time.Duration) (*x509.Certificate, error) {
	if len(hosts) == 0 {
		return nil, fmt.Errorf("サーバ証明書のホスト名が指定されていません")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("シリアル番号の生成に失敗しました: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   hosts[0],
			Organization: []string{"EDR Platform"},
		},
		NotBefore:             time.Now().Add(-1 * time.Minute),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, h)
		}
	}
	return template, nil
}

// CSRHosts returns the SANs a CSR asks for, normalised the way ParseTLSHosts
// normalises INGESTION_TLS_HOSTS, so the two can be compared as strings.
func CSRHosts(csr *x509.CertificateRequest) []string {
	var hosts []string
	for _, d := range csr.DNSNames {
		if h, why := normalizeTLSHost(d); why == "" {
			hosts = append(hosts, h)
		} else {
			hosts = append(hosts, d) // left as-is: it will not be in the allow list
		}
	}
	for _, ip := range csr.IPAddresses {
		hosts = append(hosts, ip.String())
	}
	return hosts
}

// SignServerCSR issues an ingestion server certificate for the key in csr,
// signed by caCert/caKey. The caller has already decided the SANs are allowed
// (casigner checks them against INGESTION_TLS_HOSTS).
//
// **署名するのは CSR の公開鍵と SAN だけ。** Subject・拡張・鍵用途など CSR の
// 他の部分は見ない。serverAuth 以外の用途や CA の証明書を、CSR の書き方で
// 引き出せないようにするため。
func SignServerCSR(caCert *x509.Certificate, caKey any, csr *x509.CertificateRequest, validity time.Duration) ([]byte, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSRの署名検証に失敗しました: %w", err)
	}
	if len(csr.URIs) > 0 || len(csr.EmailAddresses) > 0 {
		return nil, fmt.Errorf("サーバ証明書の CSR に DNS 名と IP 以外の SAN があります")
	}
	template, err := serverCertTemplate(CSRHosts(csr), validity)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("サーバ証明書の署名に失敗しました: %w", err)
	}
	return der, nil
}
