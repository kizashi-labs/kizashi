package enrollment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/config"
)

// deploy/install/migrate-mtls.sh switches an already-installed endpoint to
// mTLS (docs/ops/エージェントのmTLS移行手順.md). What matters is that the
// config it leaves behind is one this agent can load and that points at the
// files enrollment wrote — and that it refuses an endpoint that has no
// certificate, because that endpoint would go dark the moment it restarts.
func runMigrate(t *testing.T, cfgPath string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join("..", "..", "..", "deploy", "install", "migrate-mtls.sh")}, args...)...)
	cmd.Env = append(os.Environ(), "EDR_CONFIG_FILE="+cfgPath, "EDR_MIGRATE_NO_RESTART=1")
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run: %v", err)
	}
	return string(out), code
}

func requireScriptTools(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("migrate-mtls.sh is exercised on Linux")
	}
	for _, tool := range []string{"bash", "openssl", "awk"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateScript_SwitchesAnEnrolledEndpoint(t *testing.T) {
	requireScriptTools(t)
	dir := t.TempDir()
	ca := newPlatformCA(t)
	caPath := filepath.Join(t.TempDir(), "platform-ca.pem")
	if err := os.WriteFile(caPath, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}

	// The shape `edr-agent --enroll` leaves with an http:// server URL: the
	// three keys exist but are empty. Adding a second copy of them would make
	// the TOML unreadable and the agent would not start.
	cfgPath := filepath.Join(dir, "config.toml")
	body := "[agent]\nid = \"" + installerID + "\"\nhostname = \"h\"\n\n" +
		"[server]\nurl = \"http://edr.example.com\"\nca_cert = \"\"\nclient_cert = \"\"\nclient_key = \"\"\ngrpc_port = 9091\n\n" +
		"[logging]\nlevel = \"info\"\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}

	// Not enrolled yet: refuse, change nothing.
	out, code := runMigrate(t, cfgPath, "--ca-cert", caPath)
	if code != 2 || !strings.Contains(out, "NOT READY") {
		t.Fatalf("without a certificate: exit %d\n%s", code, out)
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != body {
		t.Fatal("config changed although the endpoint was not ready")
	}

	// Enrolled: agent.key + agent.crt with CN = the configured id.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	writePEM(t, filepath.Join(dir, KeyFile), "EC PRIVATE KEY", keyDER)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: installerID, Organization: []string{"EDR Agent"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, CertFile), "CERTIFICATE", der)

	if out, code := runMigrate(t, cfgPath, "--check", "--ca-cert", caPath); code != 0 || !strings.Contains(out, "READY") {
		t.Fatalf("--check on an enrolled endpoint: exit %d\n%s", code, out)
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != body {
		t.Fatal("--check changed the config")
	}

	if out, code := runMigrate(t, cfgPath, "--ca-cert", caPath); code != 0 {
		t.Fatalf("switch: exit %d\n%s", code, out)
	}
	if _, code := runMigrate(t, cfgPath, "--ca-cert", caPath); code != 0 {
		t.Fatal("second run failed; the script must be safe to re-run")
	}
	m := config.NewManager(cfgPath)
	if err := m.Load(); err != nil {
		t.Fatalf("the agent cannot load the migrated config: %v", err)
	}
	s := m.Get().Server
	if s.CACert != filepath.Join(dir, CAFile) || s.ClientCert != filepath.Join(dir, CertFile) || s.ClientKey != filepath.Join(dir, KeyFile) {
		t.Errorf("server = %+v", s)
	}
	if st, _ := os.Stat(cfgPath); st.Mode().Perm() != 0o640 {
		t.Errorf("config mode = %v; the rewrite must keep owner and mode", st.Mode().Perm())
	}

	if out, code := runMigrate(t, cfgPath, "--revert"); code != 0 {
		t.Fatalf("--revert: exit %d\n%s", code, out)
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != body {
		t.Errorf("--revert did not restore the original config:\n%s", b)
	}
}

// A certificate from another CA (an old lab CA, a different server) would be
// rejected at the handshake after the switch. The script must catch it first.
func TestMigrateScript_RefusesACertificateFromAnotherCA(t *testing.T) {
	requireScriptTools(t)
	dir := t.TempDir()
	issuer, other := newPlatformCA(t), newPlatformCA(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, other.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "agent.toml")
	body := "[agent]\nid = \"" + installerID + "\"\n\n[server]\nurl = \"http://x\"\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	writePEM(t, filepath.Join(dir, KeyFile), "EC PRIVATE KEY", keyDER)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: installerID},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, issuer.cert, &key.PublicKey, issuer.key)
	writePEM(t, filepath.Join(dir, CertFile), "CERTIFICATE", der)

	out, code := runMigrate(t, cfgPath, "--ca-cert", caPath)
	if code != 2 || !strings.Contains(out, "not issued by this CA") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != body {
		t.Error("config changed")
	}
}

// enrolledEndpoint lays out what enrollment leaves: a config with the id,
// agent.key and agent.crt (CN = the id, issued by ca). It returns the config
// path and its original body.
func enrolledEndpoint(t *testing.T, ca *platformCA) (dir, cfgPath, body string) {
	t.Helper()
	dir = t.TempDir()
	cfgPath = filepath.Join(dir, "agent.toml")
	body = "[agent]\nid = \"" + installerID + "\"\n\n[server]\nurl = \"http://x\"\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	writePEM(t, filepath.Join(dir, KeyFile), "EC PRIVATE KEY", keyDER)
	der, err := ca.sign(&key.PublicKey, installerID, false)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(dir, CertFile), "CERTIFICATE", der)
	return dir, cfgPath, body
}

func unchanged(t *testing.T, path, want string) {
	t.Helper()
	if b, _ := os.ReadFile(path); string(b) != want {
		t.Errorf("%s changed:\n%s", filepath.Base(path), b)
	}
}

// agent.key が agent.crt の鍵でなければ、切り替えた瞬間にハンドシェイクで落ちる。
// CN が合っているだけで READY にしてはいけない。
func TestMigrateScript_RefusesAKeyThatIsNotTheCertificates(t *testing.T) {
	requireScriptTools(t)
	ca := newPlatformCA(t)
	dir, cfgPath, body := enrolledEndpoint(t, ca)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.MarshalECPrivateKey(other)
	writePEM(t, filepath.Join(dir, KeyFile), "EC PRIVATE KEY", otherDER)

	for _, args := range [][]string{{"--check", "--ca-cert", caPath}, {"--ca-cert", caPath}} {
		out, code := runMigrate(t, cfgPath, args...)
		if code != 2 || !strings.Contains(out, "does not match") {
			t.Fatalf("%v: exit %d\n%s", args, code, out)
		}
	}
	unchanged(t, cfgPath, body)
	if _, err := os.Stat(filepath.Join(dir, CAFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("ca.crt was written although the endpoint was not ready")
	}
}

// 確かめる前に ca.crt を上書きしない。候補の CA が agent.crt の発行元でない・
// 証明書として読めない場合、置いてあった ca.crt はそのまま残る。
func TestMigrateScript_KeepsTheCAUntilTheNewOneIsVerified(t *testing.T) {
	requireScriptTools(t)
	ca := newPlatformCA(t)
	dir, cfgPath, body := enrolledEndpoint(t, ca)
	caFile := filepath.Join(dir, CAFile)
	if err := os.WriteFile(caFile, ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}

	wrong := filepath.Join(t.TempDir(), "wrong.pem")
	if err := os.WriteFile(wrong, newPlatformCA(t).pem, 0o600); err != nil {
		t.Fatal(err)
	}
	junk := filepath.Join(t.TempDir(), "junk.pem")
	if err := os.WriteFile(junk, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{wrong, junk} {
		out, code := runMigrate(t, cfgPath, "--ca-cert", src)
		if code == 0 {
			t.Fatalf("--ca-cert %s: exit 0\n%s", filepath.Base(src), out)
		}
		unchanged(t, caFile, string(ca.pem))
		unchanged(t, cfgPath, body)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 4 {
		t.Errorf("left files behind: %v", ents)
	}
}

// http:// から CA を取ると経路上で差し替えられる。--ca-cert が無ければ断り、
// 何も変えない。
func TestMigrateScript_RefusesToFetchTheCAOverHTTP(t *testing.T) {
	requireScriptTools(t)
	dir, cfgPath, body := enrolledEndpoint(t, newPlatformCA(t))
	for _, url := range []string{"http://edr.example.com", "HTTP://edr.example.com", "edr.example.com"} {
		out, code := runMigrate(t, cfgPath, "--server", url)
		if code == 0 || !strings.Contains(out, "plain HTTP") {
			t.Fatalf("--server %s: exit %d\n%s", url, code, out)
		}
		unchanged(t, cfgPath, body)
		if _, err := os.Stat(filepath.Join(dir, CAFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("ca.crt was written")
		}
	}
}

// set -euo pipefail の下で、id 行の無い設定は grep の失敗で黙って終わっていた。
func TestMigrateScript_SaysSoWhenTheConfigHasNoID(t *testing.T) {
	requireScriptTools(t)
	ca := newPlatformCA(t)
	_, cfgPath, _ := enrolledEndpoint(t, ca)
	body := "[agent]\nhostname = \"h\"\n\n[server]\nurl = \"http://x\"\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code := runMigrate(t, cfgPath, "--check")
	if code != 1 || !strings.Contains(out, "no agent id") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	unchanged(t, cfgPath, body)
}

func caFingerprint(ca *platformCA, colons bool) string {
	sum := sha256.Sum256(ca.cert.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	if !colons {
		return h
	}
	parts := make([]string, 0, len(sum))
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// The ca.crt already on the endpoint came with plaintext enrollment, and a CA
// fetched from SERVER_URL can be swapped on the path: neither is trusted
// without the fingerprint the operator took from the server (runbook §3-3).
// Before, the script took either as it was.
func TestMigrateScript_ChecksTheCAFingerprint(t *testing.T) {
	requireScriptTools(t)
	ca := newPlatformCA(t)
	dir, cfgPath, body := enrolledEndpoint(t, ca)
	caFile := filepath.Join(dir, CAFile)
	if err := os.WriteFile(caFile, ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}

	// No fingerprint, no --ca-cert: not ready, and the message says which
	// fingerprint the file has so the operator can compare.
	out, code := runMigrate(t, cfgPath, "--check")
	if code != 2 || !strings.Contains(out, "--ca-fingerprint") || !strings.Contains(out, caFingerprint(ca, false)) {
		t.Fatalf("without a fingerprint: exit %d\n%s", code, out)
	}

	// A different CA's fingerprint: not ready, nothing changes.
	other := newPlatformCA(t)
	for _, args := range [][]string{
		{"--ca-fingerprint", caFingerprint(other, true)},
		{"--ca-cert", caFile, "--ca-fingerprint", caFingerprint(other, false)},
	} {
		out, code := runMigrate(t, cfgPath, args...)
		if code != 2 || !strings.Contains(out, "fingerprint") {
			t.Fatalf("%v: exit %d\n%s", args, code, out)
		}
		unchanged(t, cfgPath, body)
		unchanged(t, caFile, string(ca.pem))
	}

	// Not a SHA-256 fingerprint at all.
	if out, code := runMigrate(t, cfgPath, "--ca-fingerprint", "abc"); code != 1 {
		t.Fatalf("malformed fingerprint: exit %d\n%s", code, out)
	}

	// The right one, in openssl's colon form and in lower case without colons.
	if out, code := runMigrate(t, cfgPath, "--check", "--ca-fingerprint", caFingerprint(ca, true)); code != 0 {
		t.Fatalf("matching fingerprint (colons): exit %d\n%s", code, out)
	}
	cmd := exec.Command("bash", filepath.Join("..", "..", "..", "deploy", "install", "migrate-mtls.sh"))
	cmd.Env = append(os.Environ(), "EDR_CONFIG_FILE="+cfgPath, "EDR_MIGRATE_NO_RESTART=1",
		"EDR_CA_FINGERPRINT="+strings.ToLower(caFingerprint(ca, false)))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("matching fingerprint (env, lower case): %v\n%s", err, b)
	}
	m := config.NewManager(cfgPath)
	if err := m.Load(); err != nil || m.Get().Server.CACert != caFile {
		t.Fatalf("not switched: %v %+v", err, m.Get().Server)
	}
}

// 9 月下旬までの版で登録した Linux 端末は、証明書を設定の隣ではなく
// <設定ディレクトリ>/certs/ に置いている。実測 (2026-10-06、検証環境の 2 台):
// CN も CA も正しいのに、スクリプトは隣しか見ず
// `NOT READY: no /etc/edr/agent.crt (the agent has not enrolled)` で止まった。
// その場は手で隣に写して移したが、鍵を 2 か所に置くことになる。
func TestMigrateScript_UsesCertsSubdirOfOlderEnrollments(t *testing.T) {
	requireScriptTools(t)
	ca := newPlatformCA(t)
	dir, cfgPath, body := enrolledEndpoint(t, ca)

	// 古い版の置き場所に移す。
	sub := filepath.Join(dir, "certs")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{CertFile, KeyFile} {
		if err := os.Rename(filepath.Join(dir, f), filepath.Join(sub, f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sub, CAFile), ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	fp := caFingerprint(ca, true)

	if out, code := runMigrate(t, cfgPath, "--check", "--ca-fingerprint", fp); code != 0 || !strings.Contains(out, "READY") {
		t.Fatalf("--check with certs/ layout: exit %d\n%s", code, out)
	}
	unchanged(t, cfgPath, body)

	if out, code := runMigrate(t, cfgPath, "--ca-fingerprint", fp); code != 0 {
		t.Fatalf("switch: exit %d\n%s", code, out)
	}
	m := config.NewManager(cfgPath)
	if err := m.Load(); err != nil {
		t.Fatalf("the agent cannot load the migrated config: %v", err)
	}
	s := m.Get().Server
	if s.CACert != filepath.Join(sub, CAFile) || s.ClientCert != filepath.Join(sub, CertFile) || s.ClientKey != filepath.Join(sub, KeyFile) {
		t.Errorf("server = %+v; want the files under certs/", s)
	}
	// 鍵を設定の隣に写していないこと。
	if _, err := os.Stat(filepath.Join(dir, KeyFile)); !os.IsNotExist(err) {
		t.Errorf("agent.key was copied next to the config (err=%v)", err)
	}
}
