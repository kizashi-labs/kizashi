package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/edr-platform/agent/internal/agentauth"
	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/enrollment"
	"github.com/edr-platform/agent/internal/transport"
)

// enrollOptions is `edr-agent --enroll`: what the server-generated sh installer
// (/api/v1/installer/linux) runs.
type enrollOptions struct {
	serverURL  string
	token      string
	configPath string
	// caCert: the platform CA, given when ingestion runs mTLS. Enrollment then
	// goes over TLS and the written config uses the client certificate.
	caCert string
	// existing is the config already at configPath (a reinstall), or nil.
	existing *config.Config
}

// enrollRPC is the Enroll call; tests swap it.
var enrollRPC = transport.Enroll

// runEnrollment implements `edr-agent --enroll`.
//
// 以前の実装には 2 つの問題があった（台帳 P1-13）。
//
//   - **TLS にするかを URL で決めていた。** `https://` なら ca_cert /
//     client_cert を設定に書いたが、REST が https でも ingestion が平文の構成
//     （既定の compose）では、エージェントは TLS で掛けに行って一切繋がらな
//     かった。今は **-ca-cert を渡されたときだけ** TLS にする。
//   - **入れ直すたびに別の端末になった。** 毎回サーバに新しい ID を振らせて
//     いたため。今は既存の設定の ID を名乗り、その ID の証明書が手元にあれば
//     登録し直さずに引き継ぐ。
func runEnrollment(opt enrollOptions) error {
	slog.Info("エージェントを登録中", "server", opt.serverURL, "tls", opt.caCert != "")

	dir := filepath.Dir(opt.configPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	certPath := filepath.Join(dir, enrollment.CertFile)
	keyPath := filepath.Join(dir, enrollment.KeyFile)

	caPath := ""
	if opt.caCert != "" {
		caPath = filepath.Join(dir, enrollment.CAFile)
		if err := placeCA(opt.caCert, caPath); err != nil {
			return err
		}
	}

	hostname, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("hostname: %w", err)
	}
	agentID := ""
	if opt.existing != nil {
		agentID = opt.existing.Agent.ID
	}

	owned := false
	if agentID != "" {
		if owned, err = ownsCertificate(certPath, keyPath, agentID); err != nil {
			return err
		}
	}
	if owned {
		slog.Info("既存の証明書を引き継ぎます（登録し直しません）", "agent_id", agentID)
	} else {
		id, err := enrollOnce(opt, agentID, hostname, caPath, certPath, keyPath)
		if err != nil {
			return err
		}
		agentID = id
	}

	if err := writeEnrolledConfig(opt.configPath, agentID, hostname, opt.serverURL, caPath, certPath, keyPath); err != nil {
		return err
	}
	slog.Info("エンロールメント完了", "agent_id", agentID, "hostname", hostname,
		"config", opt.configPath, "tls", caPath != "")
	return nil
}

// ownsCertificate reports whether certPath is this agent's certificate and its
// key is present. A missing file means "not enrolled"; any other failure to
// read the key is an error, and an unreadable certificate is replaced by
// enrolling again.
func ownsCertificate(certPath, keyPath, agentID string) (bool, error) {
	_, err := os.Stat(keyPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("stat %s: %w", keyPath, err)
	}
	cn, err := enrollment.CertCN(certPath)
	switch {
	case err == nil:
		return cn == agentID, nil
	case !errors.Is(err, os.ErrNotExist):
		slog.Warn("既存の証明書を読めません。登録し直します", "cert", certPath, "error", err)
	}
	return false, nil
}

func placeCA(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read CA certificate: %w", err)
	}
	if block, _ := pem.Decode(b); block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("%s is not a PEM certificate", src)
	}
	if filepath.Clean(src) == filepath.Clean(dst) {
		return nil
	}
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		return fmt.Errorf("write CA certificate: %w", err)
	}
	return nil
}

// enrollOnce calls Enroll and saves the key pair. agentID, when set, is
// claimed via x-agent-id; the server keeps it unless it already holds a
// certificate. Returns the ID the certificate was issued for.
func enrollOnce(opt enrollOptions, agentID, hostname, caPath, certPath, keyPath string) (string, error) {
	// 鍵は RPC の前に保存し、やり直しでも同じ鍵を使う（enrollment.LoadOrCreateKey）。
	// サーバは ID を CSR の公開鍵ごと押さえるので、応答が届かなかった後の
	// 入れ直しで鍵を作り直すと、別の端末として新しい ID が振られる。
	privKey, err := enrollment.LoadOrCreateKey(keyPath)
	if err != nil {
		return "", err
	}
	cn := agentID
	if cn == "" {
		cn = hostname
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn, Organization: []string{"EDR Agent"}},
	}, privKey)
	if err != nil {
		return "", fmt.Errorf("create CSR: %w", err)
	}

	cfg := &config.Config{
		Agent: config.AgentConfig{ID: agentID},
		Server: config.ServerConfig{
			URL:               opt.serverURL,
			GRPCPort:          9091,
			IngestionGRPCPort: 9091,
			ConnectTimeoutSec: 60,
			CACert:            caPath,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := enrollRPC(ctx, cfg, &transport.EnrollRequest{
		Token:     opt.token,
		Hostname:  hostname,
		OSType:    runtime.GOOS,
		OSVersion: osVersionString(),
		IPs:       getLocalIPs(),
		CSR:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	})
	if err != nil {
		return "", fmt.Errorf("enrollment RPC: %w", err)
	}
	if resp.SignedCert == "" {
		return "", fmt.Errorf("enrollment RPC returned no certificate")
	}

	// REST 用の秘密値は証明書より先に書く（enrollment.Run と同じ理由: 証明書が
	// 「登録済み」の印で、その後で落ちると登録し直さず、秘密値を取り戻せない）。
	if err := agentauth.SaveFile(opt.configPath, resp.AgentToken); err != nil {
		return "", fmt.Errorf("write agent token: %w", err)
	}
	if err := enrollment.WriteFileAtomic(certPath, []byte(resp.SignedCert), 0o600); err != nil {
		return "", fmt.Errorf("write certificate: %w", err)
	}
	// 平文で登録したときも CA は控えておく（後で mTLS へ移るときに使える）。
	if caPath == "" && resp.CACert != "" {
		if err := os.WriteFile(filepath.Join(filepath.Dir(certPath), enrollment.CAFile), []byte(resp.CACert), 0o644); err != nil {
			return "", fmt.Errorf("write CA certificate: %w", err)
		}
	}
	if resp.AgentID != "" {
		return resp.AgentID, nil
	}
	return agentID, nil
}

func writeEnrolledConfig(configPath, agentID, hostname, serverURL, caPath, certPath, keyPath string) error {
	quarantineDir := "/var/lib/edr-agent/quarantine"
	logFile := "/var/log/edr-agent/agent.log"
	if runtime.GOOS == "windows" {
		quarantineDir = `C:\ProgramData\EDRAgent\quarantine`
		logFile = `C:\ProgramData\EDRAgent\logs\agent.log`
	}
	// 平文なら 3 つとも空。証明書は保存してあるので、後から mTLS へ移るときは
	// ここに書き足すだけでよい（deploy/install/migrate-mtls.sh）。
	cfgCACert, cfgClientCert, cfgClientKey := "", "", ""
	if caPath != "" {
		cfgCACert, cfgClientCert, cfgClientKey = caPath, certPath, keyPath
	}

	cfgContent := fmt.Sprintf(`[agent]
id = %q
hostname = %q

[server]
url = %q
ca_cert = %q
client_cert = %q
client_key = %q
grpc_port = 9091
ingestion_grpc_port = 9091
connect_timeout_sec = 30

[collection]
process_monitoring = true
file_monitoring = true
network_monitoring = true
dns_monitoring = true
registry_monitoring = true
auth_monitoring = true
yara_scan_on_exec = true
event_batch_interval_ms = 500
local_buffer_size_mb = 100
max_events_per_second = 1000

[logging]
level = "info"
file = %q
max_size_mb = 100
max_backups = 5

[quarantine]
dir = %q
`, agentID, hostname, serverURL, cfgCACert, cfgClientCert, cfgClientKey, logFile, quarantineDir)

	if err := os.WriteFile(configPath, []byte(cfgContent), 0o644); err != nil {
		return fmt.Errorf("write config file: %w", err)
	}
	return nil
}
