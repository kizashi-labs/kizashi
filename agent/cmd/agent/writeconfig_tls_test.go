package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/enrollment"
)

// 台帳 P1-13: OS パッケージ（MSI / deb / rpm / pkg）の初回設定も既定を mTLS にした。
// 以前の -write-config は ca_cert を書かず、**登録トークンもどこにも置かなかった**
// （MSI の ENROLLMENTTOKEN も enroll.env の ENROLLMENT_TOKEN も宣言だけ）。
// パッケージで入れた端末は一度も登録されず、mTLS の取り込み口には繋がりようが無かった。

func testCA(t *testing.T) (pemPath string, fingerprint string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test platform CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "dropped-ca.crt")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return p, strings.ToUpper(hex.EncodeToString(sum[:]))
}

func clearWriteConfigEnv(t *testing.T) {
	for _, k := range []string{"EDR_ENROLLMENT_TOKEN", "EDR_CA_CERT_PATH", "EDR_CA_FINGERPRINT", "EDR_INGESTION_TLS"} {
		t.Setenv(k, "")
	}
}

func TestWriteConfig_DefaultIsMTLS_WritesCATokenAndCertPaths(t *testing.T) {
	clearWriteConfigEnv(t)
	ca, fp := testCA(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.toml")

	// トークンは環境変数から（パッケージのスクリプトはこちらで渡す）。
	t.Setenv("EDR_ENROLLMENT_TOKEN", "testtoken123")
	o := writeConfigOpts{ServerURL: "https://edr.example.com", CACert: ca, CAFingerprint: fp}.withEnv()
	if rc := runWriteConfig(cfgPath, o); rc != 0 {
		t.Fatalf("runWriteConfig = %d", rc)
	}

	m := config.NewManager(cfgPath)
	if err := m.Load(); err != nil {
		t.Fatalf("書いた設定を読み直せません: %v", err)
	}
	s := m.Get().Server
	if s.CACert != filepath.Join(dir, enrollment.CAFile) ||
		s.ClientCert != filepath.Join(dir, enrollment.CertFile) ||
		s.ClientKey != filepath.Join(dir, enrollment.KeyFile) {
		t.Errorf("証明書の 3 つの置き場所が初回登録と食い違う: %+v", s)
	}
	if b, err := os.ReadFile(s.CACert); err != nil || !strings.Contains(string(b), "BEGIN CERTIFICATE") {
		t.Errorf("CA が設定の隣に置かれていない: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, enrollment.TokenFile)); err != nil || string(b) != "testtoken123" {
		t.Errorf("登録トークンが置かれていない（以前のパッケージ経路の欠陥）: %q %v", b, err)
	}
}

func TestWriteConfig_RefusesWithoutCAOrPlaintext_LeavingNothingBehind(t *testing.T) {
	clearWriteConfigEnv(t)
	ca, fp := testCA(t)
	other, _ := testCA(t)
	for _, tc := range []struct {
		name string
		o    writeConfigOpts
	}{
		{"何も渡さない（以前の MSI / pkg の呼び方）", writeConfigOpts{Token: "testtoken"}},
		{"CA はあるがトークンが無い", writeConfigOpts{CACert: ca}},
		{"指紋が違う", writeConfigOpts{CACert: other, CAFingerprint: fp, Token: "testtoken"}},
		{"平文と CA の併用", writeConfigOpts{CACert: ca, IngestionTLS: "0"}},
		{"0/1 以外", writeConfigOpts{IngestionTLS: "false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			o := tc.o
			o.ServerURL = "https://edr.example.com"
			if rc := runWriteConfig(filepath.Join(dir, "agent.toml"), o); rc == 0 {
				t.Fatal("断るはずが 0 を返した")
			}
			// パッケージは設定の有無でサービスを起こすか決める。何も残さないこと。
			if ents, _ := os.ReadDir(dir); len(ents) != 0 {
				t.Errorf("断ったのにファイルが残った: %v", ents)
			}
		})
	}
}

func TestWriteConfig_PlaintextOnlyWhenExplicit(t *testing.T) {
	clearWriteConfigEnv(t)
	t.Setenv("EDR_INGESTION_TLS", "0")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.toml")
	if rc := runWriteConfig(cfgPath, writeConfigOpts{ServerURL: "http://edr.example.com", Token: "testtoken"}.withEnv()); rc != 0 {
		t.Fatalf("runWriteConfig = %d", rc)
	}
	m := config.NewManager(cfgPath)
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	if s := m.Get().Server; s.CACert != "" || s.ClientCert != "" {
		t.Errorf("平文なのに証明書の設定がある: %+v", s)
	}
	// 平文でもトークンは置く（登録すれば後で mTLS へ移せる。手順書 §2）。
	if _, err := os.Stat(filepath.Join(dir, enrollment.TokenFile)); err != nil {
		t.Errorf("平文でも渡されたトークンは置く: %v", err)
	}
}

// アップグレード（設定が既に在る）は、CA も平文の明示も無い古い呼び方でも
// 何もせず 0 を返す。ここで断ると既存の端末の更新が失敗扱いになる。
func TestWriteConfig_ExistingConfigIsANoOpEvenWithoutTLSOptions(t *testing.T) {
	clearWriteConfigEnv(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.toml")
	if err := os.WriteFile(cfgPath, []byte("[agent]\nid = \"keep\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := runWriteConfig(cfgPath, writeConfigOpts{ServerURL: "https://edr.example.com"}); rc != 0 {
		t.Fatalf("既存の設定で %d を返した", rc)
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != "[agent]\nid = \"keep\"\n" {
		t.Errorf("既存の設定が書き換わった: %q", b)
	}
}

// MSI はトークンをファイルのパスで渡す（-token-file）。BOM 付き（メモ帳）でも読む。
func TestWriteConfig_TokenFromFile(t *testing.T) {
	clearWriteConfigEnv(t)
	t.Setenv("EDR_ENROLLMENT_TOKEN_FILE", "")
	ca, _ := testCA(t)
	tf := filepath.Join(t.TempDir(), "token.txt")
	if err := os.WriteFile(tf, []byte("\xEF\xBB\xBFtesttokenfromfile\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	o := writeConfigOpts{ServerURL: "https://edr.example.com", CACert: ca, TokenFile: tf}
	if rc := runWriteConfig(filepath.Join(dir, "agent.toml"), o); rc != 0 {
		t.Fatalf("runWriteConfig = %d", rc)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, enrollment.TokenFile)); string(b) != "testtokenfromfile" {
		t.Errorf("enrollment.token = %q", b)
	}
	// 読めないファイルは断り、何も残さない。
	dir2 := t.TempDir()
	o.TokenFile = filepath.Join(dir2, "missing")
	if rc := runWriteConfig(filepath.Join(dir2, "agent.toml"), o); rc == 0 {
		t.Error("読めないトークンのファイルで 0 を返した")
	}
}

// WixQuietExec は展開後のコマンド行を MSI のログに書くので、そこに
// トークンそのもの（[ENROLLMENTTOKEN] や -token）を載せない（Codex の指摘、#2248）。
func TestMSICommandLineCarriesNoToken(t *testing.T) {
	b, err := os.ReadFile("../../../packaging/windows/edr-agent.wxs")
	if err != nil {
		t.Fatal(err)
	}
	var cmd string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "-write-config") && strings.Contains(l, "Value=") {
			cmd = l
		}
	}
	if cmd == "" {
		t.Fatal("ConfigureAgent のコマンド行が見つかりません（走査が空を掴んでいる）")
	}
	if strings.Contains(cmd, "[ENROLLMENTTOKEN]") || strings.Contains(cmd, "-token ") || strings.Contains(cmd, "-token&") {
		t.Errorf("MSI のコマンド行にトークンが載っています（MSI のログに残る）:\n%s", cmd)
	}
	if !strings.Contains(cmd, "-token-file") {
		t.Errorf("MSI がトークンのファイルを渡していません:\n%s", cmd)
	}
}
