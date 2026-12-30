package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/agentauth"
	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/transport"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const installerID = "0b5d4bb4-3c1e-4c4e-9d9b-6f2f7d1c6a11"

// installPs1Config is the shape deploy/install/install.ps1 writes (abridged,
// CRLF like Set-Content on Windows).
const installPs1Config = "# Kizashi Agent Configuration\r\n" +
	"[agent]\r\n" +
	"id       = \"" + installerID + "\"\r\n" +
	"hostname = \"WIN-1\"\r\n" +
	"\r\n" +
	"[server]\r\n" +
	"url                  = \"https://edr.example.com\"\r\n" +
	"grpc_port            = 9090\r\n" +
	"ingestion_grpc_port  = 9091\r\n" +
	"\r\n" +
	"[collection]\r\n" +
	"monitored_paths    = [\"C:\\\\Users\", \"C:\\\\ProgramData\"]\r\n" +
	"\r\n" +
	"[quarantine]\r\n" +
	"id_like_key = \"not-the-agent-id\"\r\n"

type fakeServer struct {
	calls     int
	gotToken  string
	gotID     string
	assignID  string // "" = echo the claimed ID, as the fixed server does
	err       error
	emptyCert bool
	keyDir    string   // when set, records whether agent.key was on disk at call time
	keys      []string // SubjectPublicKeyInfo of each CSR
	keyOnDisk []bool
}

func (f *fakeServer) enroll(ctx context.Context, cfg *config.Config, req *transport.EnrollRequest) (*transport.EnrollResponse, error) {
	f.calls++
	f.gotToken = req.Token
	f.gotID = cfg.Agent.ID
	if block, _ := pem.Decode([]byte(req.CSR)); block != nil {
		if csr, err := x509.ParseCertificateRequest(block.Bytes); err == nil {
			f.keys = append(f.keys, string(csr.RawSubjectPublicKeyInfo))
		}
	}
	if f.keyDir != "" {
		f.keyOnDisk = append(f.keyOnDisk, exists(filepath.Join(f.keyDir, KeyFile)))
	}
	if f.err != nil {
		return nil, f.err
	}
	id := f.assignID
	if id == "" {
		id = cfg.Agent.ID
	}
	cert := "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
	if f.emptyCert {
		cert = ""
	}
	return &transport.EnrollResponse{AgentID: id, SignedCert: cert, CACert: "ca"}, nil
}

func setup(t *testing.T, token string) (dir, cfgPath string, cfg *config.Config) {
	t.Helper()
	dir = t.TempDir()
	cfgPath = filepath.Join(dir, "agent.toml")
	if err := os.WriteFile(cfgPath, []byte(installPs1Config), 0o640); err != nil {
		t.Fatal(err)
	}
	if token != "" {
		if err := os.WriteFile(filepath.Join(dir, TokenFile), []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := config.NewManager(cfgPath)
	if err := m.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	return dir, cfgPath, m.Get()
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// The 2026-09-26 failure: install.ps1 left enrollment.token and nothing read
// it. On first start the agent must now enroll with it, under the ID the
// installer wrote, and leave the rest of the config alone.
func TestRun_EnrollsWithTheInstallerToken(t *testing.T) {
	dir, cfgPath, cfg := setup(t, "tok-123")
	f := &fakeServer{}

	res, err := Run(context.Background(), cfgPath, cfg, HostInfo{Hostname: "WIN-1"}, f.enroll)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if f.calls != 1 || f.gotToken != "tok-123" {
		t.Fatalf("enroll calls=%d token=%q, want 1 call with the file's token", f.calls, f.gotToken)
	}
	if f.gotID != installerID {
		t.Errorf("enrolled as %q, want the installer's ID %q", f.gotID, installerID)
	}
	if res.Outcome != Enrolled || res.IDChanged || res.AgentID != installerID {
		t.Errorf("result = %+v", res)
	}
	for _, name := range []string{KeyFile, CertFile, CAFile} {
		if !exists(filepath.Join(dir, name)) {
			t.Errorf("%s not written", name)
		}
	}
	if exists(filepath.Join(dir, TokenFile)) {
		t.Error("the token is a credential; it must be removed once used")
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != installPs1Config {
		t.Errorf("config changed although the ID was kept:\n%s", b)
	}
}

// Second start (and reinstall, which rewrites the token but keeps agent.toml
// and the certificate): no second enrollment, which would give the endpoint a
// new identity.
func TestRun_DoesNotReEnroll(t *testing.T) {
	dir, cfgPath, cfg := setup(t, "tok-123")
	writeCert(t, filepath.Join(dir, CertFile), installerID)
	f := &fakeServer{}
	res, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if f.calls != 0 {
		t.Errorf("enrolled again (%d calls) although a certificate is on disk", f.calls)
	}
	if res.Outcome != AlreadyEnrolled {
		t.Errorf("outcome = %v, want AlreadyEnrolled", res.Outcome)
	}
	if exists(filepath.Join(dir, TokenFile)) {
		t.Error("stale token left on disk")
	}
}

// uninstall.ps1 used to leave agent.crt behind while removing agent.toml, so a
// reinstall got a fresh ID next to a certificate for the old one. That leftover
// must not be read as "this ID is enrolled".
func TestRun_LeftoverCertForAnotherIDDoesNotCount(t *testing.T) {
	dir, cfgPath, cfg := setup(t, "tok-123")
	writeCert(t, filepath.Join(dir, CertFile), "11111111-2222-4333-8444-555555555555")
	f := &fakeServer{}
	res, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if f.calls != 1 || res.Outcome != Enrolled {
		t.Errorf("calls=%d outcome=%v, want a fresh enrollment", f.calls, res.Outcome)
	}
}

func writeCert(t *testing.T, path, cn string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRun_NoTokenDoesNothing(t *testing.T) {
	_, cfgPath, cfg := setup(t, "")
	f := &fakeServer{}
	res, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll)
	if err != nil || f.calls != 0 || res.Outcome != NoToken {
		t.Errorf("res=%+v err=%v calls=%d", res, err, f.calls)
	}
}

// Server unreachable at first start: keep the token so the next start retries,
// and leave no half-enrolled state (a cert without a key, or vice versa).
func TestRun_FailureKeepsTheTokenForTheNextStart(t *testing.T) {
	dir, cfgPath, cfg := setup(t, "tok-123")
	f := &fakeServer{err: errors.New("unavailable")}
	if _, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll); err == nil {
		t.Fatal("expected an error")
	}
	if !exists(filepath.Join(dir, TokenFile)) {
		t.Error("token removed after a failed enrollment")
	}
	if exists(filepath.Join(dir, CertFile)) {
		t.Error("certificate written after a failed enrollment")
	}

	f2 := &fakeServer{emptyCert: true}
	if _, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f2.enroll); err == nil {
		t.Fatal("a response without a certificate must not count as enrolled")
	}
	if !exists(filepath.Join(dir, TokenFile)) || exists(filepath.Join(dir, CertFile)) {
		t.Error("empty-cert response was treated as success")
	}
}

// When the server assigns another ID (an older server, or the ID already holds
// a certificate), only the [agent] id line changes; the certificate's CN is
// that ID, so the config must follow it.
func TestRun_AssignedIDRewritesOnlyTheAgentIDLine(t *testing.T) {
	_, cfgPath, cfg := setup(t, "tok-123")
	const assigned = "7d3e2a51-1111-4c4e-9d9b-6f2f7d1c6a11"
	f := &fakeServer{assignID: assigned}

	res, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.IDChanged || res.AgentID != assigned {
		t.Errorf("result = %+v", res)
	}
	b, _ := os.ReadFile(cfgPath)
	want := strings.Replace(installPs1Config, installerID, assigned, 1)
	if string(b) != want {
		t.Errorf("config after rewrite:\n%q\nwant:\n%q", b, want)
	}
	m := config.NewManager(cfgPath)
	if err := m.Load(); err != nil {
		t.Fatalf("rewritten config does not load: %v", err)
	}
	if got := m.Get().Agent.ID; got != assigned {
		t.Errorf("reloaded id = %q, want %q", got, assigned)
	}
}

func TestReadToken_TrimsBOMAndWhitespace(t *testing.T) {
	p := filepath.Join(t.TempDir(), TokenFile)
	if err := os.WriteFile(p, []byte("\xef\xbb\xbf  tok-123\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readToken(p); err != nil || got != "tok-123" {
		t.Errorf("readToken = %q, %v", got, err)
	}
}

// The installers and the agent must agree on where the token lives: next to
// the config the service is started with. If either side moves, enrollment
// silently stops happening again — which is exactly the bug this package fixes.
func TestInstallers_WriteTheTokenNextToTheConfig(t *testing.T) {
	ps1 := readRepoFile(t, "deploy/install/install.ps1")
	for _, re := range []string{
		`\$ConfigFile\s*=\s*Join-Path \$InstallDir 'agent\.toml'`,
		`\$tokenFile\s*=\s*Join-Path \$InstallDir '` + regexp.QuoteMeta(TokenFile) + `'`,
	} {
		if !regexp.MustCompile(re).MatchString(ps1) {
			t.Errorf("install.ps1 no longer matches %s", re)
		}
	}
	// mTLS (-IngestionTls / EDR_INGESTION_TLS=1): the installer names the
	// certificate files before they exist, and enrollment must create exactly
	// those — otherwise a late enrollment is never picked up without a restart.
	for _, re := range []string{
		`client_cert\s+= .*Join-Path \$InstallDir '` + regexp.QuoteMeta(CertFile) + `'`,
		`client_key\s+= .*Join-Path \$InstallDir '` + regexp.QuoteMeta(KeyFile) + `'`,
		`\$CaCertFile\s*=\s*Join-Path \$InstallDir '` + regexp.QuoteMeta(CAFile) + `'`,
	} {
		if !regexp.MustCompile(re).MatchString(ps1) {
			t.Errorf("install.ps1 no longer matches %s", re)
		}
	}
	sh := readRepoFile(t, "deploy/install/install.sh")
	for _, re := range []string{
		`client_cert\s+= \\"\$\{CONFIG_DIR\}/` + regexp.QuoteMeta(CertFile) + `\\"`,
		`client_key\s+= \\"\$\{CONFIG_DIR\}/` + regexp.QuoteMeta(KeyFile) + `\\"`,
		`CA_CERT_FILE="\$\{CONFIG_DIR\}/` + regexp.QuoteMeta(CAFile) + `"`,
	} {
		if !regexp.MustCompile(re).MatchString(sh) {
			t.Errorf("install.sh no longer matches %s", re)
		}
	}
	for _, re := range []string{
		`CONFIG_FILE="\$\{CONFIG_DIR\}/agent\.toml"`,
		`token_file="\$\{CONFIG_DIR\}/` + regexp.QuoteMeta(TokenFile) + `"`,
	} {
		if !regexp.MustCompile(re).MatchString(sh) {
			t.Errorf("install.sh no longer matches %s", re)
		}
	}
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// The server binds an ID to the CSR's public key; a retry after a lost
// response or a failed save keeps the ID only if it presents the same key.
// So the key must be on disk before the RPC and reused by the next attempt.
func TestRun_RetryUsesTheSameKey(t *testing.T) {
	dir, cfgPath, cfg := setup(t, "tok-123")
	f := &fakeServer{err: errors.New("response lost"), keyDir: dir}
	if _, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll); err == nil {
		t.Fatal("expected an error")
	}
	f.err = nil
	if _, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(f.keys) != 2 || f.keys[0] != f.keys[1] {
		t.Fatalf("CSR keys across attempts differ (%d CSRs); the server would treat the retry as another endpoint", len(f.keys))
	}
	for i, onDisk := range f.keyOnDisk {
		if !onDisk {
			t.Errorf("attempt %d: agent.key was not saved before the RPC", i+1)
		}
	}
}

// A corrupt key file (e.g. from an older build) is replaced, not fatal.
func TestRun_UnreadableKeyIsReplaced(t *testing.T) {
	dir, cfgPath, cfg := setup(t, "tok-123")
	if err := os.WriteFile(filepath.Join(dir, KeyFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{}
	if _, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, KeyFile)); string(b) == "garbage" {
		t.Error("corrupt key was kept")
	}
}

// WriteFileAtomic leaves no temporary files behind and creates the file 0600.
func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, CertFile)
	if err := WriteFileAtomic(p, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "b" {
		t.Errorf("content = %q", b)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("leftover files: %v", ents)
	}
}

// install.sh's last-resort agent ID (no uuidgen, no /proc/sys/kernel/random/uuid)
// must be a UUID: the server rejects anything else, and this package would then
// retry enrollment on every start. Runs the installer's own pipeline.
func TestInstallSh_FallbackAgentIDIsAUUID(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("sha256sum not available")
	}
	sh := readRepoFile(t, "deploy/install/install.sh")
	m := regexp.MustCompile(`(?m)^\s*# Fallback: derive from hostname \+ timestamp[^\n]*\n(?:\s*#[^\n]*\n)*\s*agent_id="\$\((.*)\)"\s*$`).FindStringSubmatch(sh)
	if m == nil {
		t.Fatal("fallback agent_id line not found in install.sh")
	}
	out, err := exec.Command("bash", "-c", m[1]).Output()
	if err != nil {
		t.Fatalf("run fallback pipeline: %v", err)
	}
	id := strings.TrimSpace(string(out))
	if _, err := uuid.Parse(id); err != nil || len(id) != 36 {
		t.Errorf("fallback agent ID %q is not a UUID: %v", id, err)
	}
}

// Certificate renewal rewrites agent.key as PKCS#8. A renewed endpoint that
// enrolls again must keep that key (same key = same ID on the server).
func TestLoadOrCreateKey_ReadsTheRenewalPKCS8Key(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, KeyFile)
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(k) {
		t.Fatal("a PKCS#8 key written by certificate renewal was replaced by a new key")
	}
}

// A token the server refuses (PermissionDenied) is set aside so it is not
// retried on every start and does not sit on disk as a usable credential. A
// failure the server reports as anything else keeps the token for next time
// (TestRun_FailureKeepsTheTokenForTheNextStart).
func TestRun_RefusedTokenIsSetAside(t *testing.T) {
	dir, cfgPath, cfg := setup(t, "revoked")
	f := &fakeServer{err: fmt.Errorf("enroll rpc: %w", status.Error(codes.PermissionDenied, "無効な登録トークンです"))}
	if _, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll); err == nil {
		t.Fatal("expected an error")
	}
	if exists(filepath.Join(dir, TokenFile)) {
		t.Error("the refused token is still where Run reads it")
	}
	if b, err := os.ReadFile(filepath.Join(dir, TokenFile+RejectedSuffix)); err != nil || string(b) != "revoked" {
		t.Errorf("refused token not kept for the operator: %q, %v", b, err)
	}
	res, err := Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll)
	if err != nil || res.Outcome != NoToken || f.calls != 1 {
		t.Errorf("second start: res=%+v err=%v calls=%d, want NoToken without a call", res, err, f.calls)
	}

	for _, code := range []codes.Code{codes.Unavailable, codes.Internal, codes.DeadlineExceeded} {
		dir, cfgPath, cfg := setup(t, "tok")
		f := &fakeServer{err: status.Error(code, "x")}
		_, _ = Run(context.Background(), cfgPath, cfg, HostInfo{}, f.enroll)
		if !exists(filepath.Join(dir, TokenFile)) {
			t.Errorf("%v: token set aside although the server did not refuse it", code)
		}
	}
}

// Hand-written configs: a single-quoted (TOML literal) id, and a BOM right
// before a first-line [agent]. Either used to defeat the rewrite after the
// certificate was saved, so each start enrolled again under a new ID.
func TestSetTOMLKeys_LiteralStringAndBOM(t *testing.T) {
	const assigned = "7d3e2a51-1111-4c4e-9d9b-6f2f7d1c6a11"
	for name, tc := range map[string]struct{ in, want string }{
		"single quotes": {
			"[agent]\nid = '" + installerID + "' # set by hand\n",
			"[agent]\nid = \"" + assigned + "\" # set by hand\n",
		},
		"BOM then [agent]": {
			"\ufeff[agent]\r\nid = \"" + installerID + "\"\r\n",
			"\ufeff[agent]\r\nid = \"" + assigned + "\"\r\n",
		},
		"escaped quote in value": {
			"[agent]\nid = \"a\\\"b\"\n",
			"[agent]\nid = \"" + assigned + "\"\n",
		},
	} {
		p := filepath.Join(t.TempDir(), "agent.toml")
		if err := os.WriteFile(p, []byte(tc.in), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := setTOMLKeys(p, "agent", [][2]string{{"id", assigned}}); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if b, _ := os.ReadFile(p); string(b) != tc.want {
			t.Errorf("%s: got %q, want %q", name, b, tc.want)
		}
	}
}

// agent.toml is replaced atomically (no truncate-in-place that a power cut
// leaves empty) and keeps the permissions the installer gave it.
func TestReplaceFile_AtomicKeepsPermissions(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.toml")
	if err := os.WriteFile(p, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o640); err != nil { // umask-proof
		t.Fatal(err)
	}
	if err := replaceFile(p, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Errorf("content = %q", b)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
			t.Errorf("mode = %v, want 0640 (the installer's)", fi.Mode().Perm())
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("temporary file left behind: %v", ents)
	}
	if err := replaceFile(filepath.Join(dir, "missing.toml"), []byte("x")); err == nil {
		t.Error("replacing a file that does not exist must fail (there are no permissions to keep)")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("temporary file left behind after a failure: %v", ents)
	}
}

func enrollWithToken(f *fakeServer) EnrollFunc {
	return func(ctx context.Context, c *config.Config, req *transport.EnrollRequest) (*transport.EnrollResponse, error) {
		resp, err := f.enroll(ctx, c, req)
		if err == nil {
			resp.AgentToken = "rest-secret"
		}
		return resp, err
	}
}

// 登録で受け取った REST の秘密値（X-Agent-Token）を設定の隣に保存する。
func TestRun_SavesTheAgentToken(t *testing.T) {
	_, cfgPath, cfg := setup(t, "tok-123")
	if _, err := Run(context.Background(), cfgPath, cfg, HostInfo{Hostname: "WIN-1"}, enrollWithToken(&fakeServer{})); err != nil {
		t.Fatalf("Run: %v", err)
	}
	b, err := os.ReadFile(agentauth.PathFor(cfgPath))
	if err != nil || string(b) != "rest-secret" {
		t.Fatalf("秘密値が保存されていない: %q %v", b, err)
	}
}

// 秘密値を書けなければ、証明書も書かずに失敗する（＝次の起動で登録し直す）。
//
// 証明書が「登録済み」の印なので、秘密値より先に書くと、間で落ちた端末は
// 登録し直さず、秘密値を二度と受け取れません。
func TestRun_NoCertificateWithoutTheAgentToken(t *testing.T) {
	dir, cfgPath, cfg := setup(t, "tok-123")
	// 保存先をディレクトリにして、書き込みを必ず失敗させる。
	if err := os.Mkdir(agentauth.PathFor(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), cfgPath, cfg, HostInfo{Hostname: "WIN-1"}, enrollWithToken(&fakeServer{})); err == nil {
		t.Fatal("秘密値を保存できないのに登録が成功した")
	}
	if exists(filepath.Join(dir, CertFile)) {
		t.Error("秘密値を保存できないのに証明書が書かれた（次の起動で登録し直さなくなる）")
	}
	if !exists(filepath.Join(dir, TokenFile)) {
		t.Error("登録トークンが消えた（次の起動でやり直せない）")
	}
}
