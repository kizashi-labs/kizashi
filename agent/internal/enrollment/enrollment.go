// Package enrollment performs the agent's first-run enrollment from the token
// the installer leaves next to the config.
//
// # なぜエージェント側で登録するのか
//
// deploy/install/install.ps1 と install.sh は、登録トークンを
// `<設定ディレクトリ>/enrollment.token` に書き、エージェント ID を自分で振って
// agent.toml に書きます。**そのトークンを読むコードはどこにも無く**、Enroll RPC
// を呼ぶのは `edr-agent --enroll` だけでした（サーバが配る sh インストーラだけが
// それを使う）。スクリプトで入れた端末は一度も登録されず、ハートビートが
// agents 行を自動作成するまで、ハードニング・ソフトウェア・暗号化の報告が
// 行の無い ID に届いて HTTP 500 になっていました（2026-09-26 に Windows 実機で
// 観測）。
//
// インストーラに `--enroll` を呼ばせる形を採らなかった理由:
//
//   - `--enroll` は設定ファイルを**丸ごと書き直す**（インストーラが書いた
//     監視パスやログ設定、ingestion_grpc_port が消える）。
//   - `--enroll` は ID をサーバに振らせるので、**入れ直すたびに別の端末になる**。
//     インストーラが既存 ID を引き継ぐ仕組み（Get-ExistingAgentId /
//     existing_agent_id）と正面から衝突する。
//   - インストール時点でサーバに届かなければインストールごと失敗させるしか
//     なくなる。起動時に登録すれば、届かなくても端末は動き、次回起動で登録する。
//   - OS パッケージ（MSI / deb / pkg）も同じ場所にトークンを置けば同じ経路に乗る。
//
// ここでは設定に書かれた ID のまま登録します（x-agent-id で名乗る。サーバは
// 証明書をまだ渡していない ID か、同じ鍵に渡した ID ならそれを使う）。サーバが
// 別の ID を返したときに限り、agent.toml の id 行だけを書き換えます。
package enrollment

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/agentauth"
	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/keyfile"
	"github.com/edr-platform/agent/internal/transport"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// File names, all in the config file's directory. agent.key / agent.crt /
// ca.crt are the names `edr-agent --enroll` has always used, so an endpoint
// enrolled either way looks the same on disk.
const (
	TokenFile = "enrollment.token"
	// RejectedSuffix is appended to a token the server refused.
	RejectedSuffix = ".rejected"
	KeyFile        = "agent.key"
	CertFile       = "agent.crt"
	CAFile         = "ca.crt"
)

// EnrollFunc performs the Enroll RPC. transport.Enroll in production.
type EnrollFunc func(ctx context.Context, cfg *config.Config, req *transport.EnrollRequest) (*transport.EnrollResponse, error)

// HostInfo is what the Enroll request reports about the endpoint.
type HostInfo struct {
	Hostname  string
	OSType    string
	OSVersion string
	IPs       []string
}

// Outcome says what Run did.
type Outcome int

const (
	// NoToken: there is no enrollment.token — the endpoint was set up some
	// other way, or already enrolled and the token was removed.
	NoToken Outcome = iota
	// AlreadyEnrolled: a certificate from an earlier enrollment is on disk. The
	// stale token is removed and nothing is sent.
	AlreadyEnrolled
	// Enrolled: the RPC succeeded and the certificate was saved.
	Enrolled
)

// Result is Run's report. AgentID is the ID the endpoint now has; IDChanged is
// true when the server assigned a different one. ConfigChanged is true
// whenever agent.toml was rewritten (a new ID, or the client certificate
// wired in for mTLS), in which case the caller must reload the config.
type Result struct {
	Outcome       Outcome
	AgentID       string
	IDChanged     bool
	ConfigChanged bool
}

// Run enrolls the agent if the installer left an enrollment token.
//
// It must run before anything reports to the server under cfg.Agent.ID, so the
// agents row exists before the first report arrives.
//
// On failure the token is left in place and the error returned; the agent is
// expected to carry on (heartbeats still register it) and retry on next start.
func Run(ctx context.Context, configPath string, cfg *config.Config, host HostInfo, enroll EnrollFunc) (Result, error) {
	dir := filepath.Dir(configPath)
	tokenPath := filepath.Join(dir, TokenFile)

	token, err := readToken(tokenPath)
	if err != nil {
		return Result{}, err
	}
	if token == "" {
		return Result{Outcome: NoToken, AgentID: cfg.Agent.ID}, nil
	}

	// **入れ直しで登録し直さない。** インストーラは入れ直しのたびにトークンを
	// 書くが、証明書が残っているなら端末はもう登録済みで、ID も agent.toml に
	// 引き継がれている。ここで登録すると、サーバは証明書発行済みの ID を
	// 引き継がせないので、別の端末ができてしまう。
	//
	// 証明書は **CN が今の ID と一致するときだけ**登録済みの印として扱う。
	// 設定だけ消えて証明書が残った端末（入れ直しで ID が新しくなった）では、
	// 残った証明書は別の ID のもので、それを理由に登録を飛ばすと新しい ID は
	// 永久に登録されない。
	certPath := filepath.Join(dir, CertFile)
	cn, err := CertCN(certPath)
	switch {
	case err == nil && cfg.Agent.ID != "" && cn == cfg.Agent.ID:
		changed, err := wireClientCert(configPath, cfg)
		if err != nil {
			return Result{}, err
		}
		removeToken(tokenPath)
		return Result{Outcome: AlreadyEnrolled, AgentID: cfg.Agent.ID, ConfigChanged: changed}, nil
	case err == nil:
		slog.Warn("残っている証明書は別の ID のものです。登録し直します",
			"cert", certPath, "cert_cn", cn, "agent_id", cfg.Agent.ID)
	case !errors.Is(err, os.ErrNotExist):
		slog.Warn("残っている証明書を読めません。登録し直します", "cert", certPath, "error", err)
	}

	// **鍵は RPC の前に保存し、次の試行でも同じ鍵を使う。** サーバは ID を
	// CSR の公開鍵に結び付けて押さえる。応答が届かなかった、証明書の保存に
	// 失敗した、といった理由で登録し直すとき、同じ鍵なら同じ ID で再発行
	// される。毎回鍵を作り直すと、サーバからは別の鍵＝別の端末に見え、新しい
	// ID が振られて同じ端末が 2 行になる。
	key, err := LoadOrCreateKey(filepath.Join(dir, KeyFile))
	if err != nil {
		return Result{}, err
	}
	csrCN := cfg.Agent.ID
	if csrCN == "" {
		csrCN = host.Hostname
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: csrCN, Organization: []string{"EDR Agent"}},
	}, key)
	if err != nil {
		return Result{}, fmt.Errorf("create CSR: %w", err)
	}

	resp, err := enroll(ctx, cfg, &transport.EnrollRequest{
		Token:     token,
		Hostname:  host.Hostname,
		OSType:    host.OSType,
		OSVersion: host.OSVersion,
		IPs:       host.IPs,
		CSR:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	})
	if status.Code(err) == codes.PermissionDenied {
		// **サーバが拒否したトークンは退避し、以後は試さない。** 失効・入れ替えた
		// トークンを残すと、オフラインの端末でも起動のたびに登録を試み、どの端末でも
		// 登録できる資格情報をディスクに置き続ける。サーバはトークンを確かめられ
		// なかっただけのとき（DB 障害）は Unavailable を返すので、ここには来ない。
		rejected := tokenPath + RejectedSuffix
		if rerr := os.Rename(tokenPath, rejected); rerr != nil {
			slog.Warn("拒否された登録トークンを退避できませんでした。手で消してください",
				"path", tokenPath, "error", rerr)
		}
		return Result{}, fmt.Errorf("enrollment token refused (moved to %s; place a valid token at %s to enroll): %w",
			rejected, tokenPath, err)
	}
	if err != nil {
		return Result{}, fmt.Errorf("enrollment RPC: %w", err)
	}
	if resp.SignedCert == "" {
		return Result{}, errors.New("enrollment RPC returned no certificate")
	}

	// The key is already on disk (LoadOrCreateKey). agent.crt is what marks the
	// endpoint as enrolled, so it is written last and atomically: a crash leaves
	// either no certificate (retry with the same key, same ID) or a whole one.
	if resp.CACert != "" {
		if err := WriteFileAtomic(filepath.Join(dir, CAFile), []byte(resp.CACert), 0o600); err != nil {
			return Result{}, fmt.Errorf("write CA certificate: %w", err)
		}
	}

	// REST 用の秘密値（X-Agent-Token）は **証明書より先に**書きます。証明書が
	// 「登録済み」の印なので、証明書の後で落ちると次の起動は登録し直さず、
	// 秘密値はもう手に入りません（サーバは登録のたびに入れ替えて返すので、
	// 登録し直せば取り戻せます。先に書くのはそのためです）。
	if err := agentauth.SaveFile(configPath, resp.AgentToken); err != nil {
		return Result{}, fmt.Errorf("write agent token: %w", err)
	}

	// The certificate goes before the ID rewrite. If the rewrite then fails,
	// the next start sees a certificate whose CN is not the configured ID,
	// ignores it and enrolls again under the old (still cert-less) ID — rather
	// than a config pointing at an ID with no certificate on disk.
	if err := WriteFileAtomic(filepath.Join(dir, CertFile), []byte(resp.SignedCert), 0o600); err != nil {
		return Result{}, fmt.Errorf("write certificate: %w", err)
	}

	res := Result{Outcome: Enrolled, AgentID: cfg.Agent.ID}
	if resp.AgentID != "" && resp.AgentID != cfg.Agent.ID {
		if err := setTOMLKeys(configPath, "agent", [][2]string{{"id", resp.AgentID}}); err != nil {
			return Result{}, fmt.Errorf("record assigned agent ID %s: %w", resp.AgentID, err)
		}
		res.AgentID = resp.AgentID
		res.IDChanged = true
		res.ConfigChanged = true
	}
	changed, err := wireClientCert(configPath, cfg)
	if err != nil {
		return Result{}, err
	}
	res.ConfigChanged = res.ConfigChanged || changed

	removeToken(tokenPath)
	return res, nil
}

// LoadOrCreateKey returns the RSA key at path, creating and saving one first if
// there is none. An unreadable key file is replaced: whatever it was, no
// certificate can be used with it.
func LoadOrCreateKey(path string) (*rsa.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		// 登録は PKCS#1（"RSA PRIVATE KEY"）で書くが、証明書の更新
		// （transport.RenewCertificate）は PKCS#8（"PRIVATE KEY"）で書き直す。
		// 両方読めないと、更新を経た端末が登録し直したときに鍵を作り直し、
		// サーバからは別の鍵＝別の端末に見えて新しい ID が振られる。
		if block, _ := pem.Decode(b); block != nil {
			if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				return k, nil
			}
			if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if rk, ok := k.(*rsa.PrivateKey); ok {
					return rk, nil
				}
			}
		}
		slog.Warn("既存の秘密鍵を読めません。作り直します", "path", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate key pair: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	// 0600 は Windows では効かない。keyfile が鍵自身に SYSTEM と Administrators
	// だけの DACL を付ける（置き場所の ACL に頼らない）。
	if err := keyfile.WriteAtomic(path, keyPEM); err != nil {
		return nil, fmt.Errorf("write private key: %w", err)
	}
	return key, nil
}

// WriteFileAtomic writes data to a temporary file in path's directory, syncs
// it and renames it over path, so readers see either the old file or the whole
// new one. The temporary file is created 0600 (os.CreateTemp), but on Windows
// it inherits the directory's ACL, as the final file would: use it for the
// certificates only. The private key goes through keyfile.WriteAtomic.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return cleanup(err)
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// CertCN returns the CommonName of the certificate at path.
func CertCN(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", errors.New("not PEM")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	return c.Subject.CommonName, nil
}

func readToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s: %w", TokenFile, err)
	}
	// Set-Content -Encoding UTF8 on PowerShell 5.1 writes a BOM; install.ps1
	// uses ASCII today, but a hand-written token must not fail on it.
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	return strings.TrimSpace(string(b)), nil
}

// removeToken deletes the token once it has served its purpose. A token left
// on disk is a credential that can enroll any machine; failing to delete it is
// not fatal (agent.crt already stops re-enrollment) but must not be silent.
func removeToken(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("登録トークンを削除できませんでした。手で消してください", "path", path, "error", err)
	}
}

// wireClientCert points [server] client_cert / client_key at the enrolled
// key pair when the agent talks TLS to ingestion (ca_cert is set).
//
// **ca_cert が無いとき（平文 gRPC）は何もしない。** 証明書を書いても平文の
// 接続では使われず、逆に平文の ingestion に TLS で掛けに行くことはできない
// ので、接続方式はインストーラが ca_cert を書いたかどうかだけで決まる。
// ca_cert があるのに client_cert が無いと、エージェントは TLS で掛けに
// 行ってクライアント証明書を読めずに接続できないので、ここで必ず埋める。
func wireClientCert(configPath string, cfg *config.Config) (bool, error) {
	if cfg.Server.CACert == "" {
		return false, nil
	}
	dir := filepath.Dir(configPath)
	certPath, keyPath := filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)
	if cfg.Server.ClientCert == certPath && cfg.Server.ClientKey == keyPath {
		return false, nil
	}
	if _, err := os.Stat(keyPath); err != nil {
		return false, fmt.Errorf("client key for %s: %w", certPath, err)
	}
	if err := setTOMLKeys(configPath, "server", [][2]string{
		{"client_cert", certPath},
		{"client_key", keyPath},
	}); err != nil {
		return false, fmt.Errorf("record client certificate in %s: %w", configPath, err)
	}
	return true, nil
}

// tomlKeyLine matches `key = "..."` and `key = '...'` (TOML basic and literal
// strings). Matching only double quotes let a hand-written single-quoted id
// survive the rewrite after the certificate was saved, so every start enrolled
// again and got yet another ID.
var tomlKeyLine = regexp.MustCompile(`^(\s*([A-Za-z0-9_-]+)\s*=\s*)(?:"(?:[^"\\]|\\.)*"|'[^']*')(.*)$`)

// setTOMLKeys sets string keys in one table of the config, replacing the line
// that already holds each key, or adding it right after the table header.
//
// **設定ファイル全体を書き直さない。** インストーラが書いた監視パス・ログ設定・
// ポートはそのまま残す（`--enroll` が全体を書き直してそれらを失っていた）。
//
// 書き込みは replaceFile（一時ファイル → fsync → rename）で行い、元のファイルの
// 権限（install.ps1 が付けた ACL、install.sh の所有者 root:edr-agent と mode）を
// 一時ファイルに写してから置き換える。上書き（O_TRUNC）だと、途中の電源断で
// 空や途中までの agent.toml が残り、以後エージェントが起動しなくなる。
func setTOMLKeys(configPath, table string, kv [][2]string) error {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	want := map[string]string{}
	for _, p := range kv {
		want[p[0]] = p[1]
	}
	done := map[string]bool{}

	// SplitAfter keeps each line's own terminator, so a CRLF file (install.ps1
	// on Windows) stays CRLF.
	lines := bytes.SplitAfter(data, []byte("\n"))
	section := ""
	headerAt, eol := -1, "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		eol = "\r\n"
	}
	out := make([]string, 0, len(lines)+len(kv))
	for i, raw := range lines {
		line := string(raw)
		body := strings.TrimRight(line, "\r\n")
		if i == 0 {
			// A BOM (Notepad, Set-Content -Encoding UTF8 on PS 5.1) is kept in
			// the file but must not hide a first-line [agent] header.
			body = strings.TrimPrefix(body, "\ufeff")
		}
		if t := strings.TrimSpace(body); strings.HasPrefix(t, "[") {
			if end := strings.Index(t, "]"); end > 0 {
				section = strings.TrimSpace(strings.Trim(t[:end], "["))
				if section == table && headerAt < 0 {
					headerAt = len(out)
				}
			}
		} else if section == table {
			if m := tomlKeyLine.FindStringSubmatch(body); m != nil {
				if v, ok := want[m[2]]; ok && !done[m[2]] {
					line = m[1] + strconv.Quote(v) + m[3] + line[len(body):]
					done[m[2]] = true
				}
			}
		}
		out = append(out, line)
	}
	if headerAt < 0 {
		return fmt.Errorf("no [%s] table in %s", table, configPath)
	}
	var missing []string
	if !strings.HasSuffix(out[headerAt], "\n") {
		out[headerAt] += eol // the header was the file's last, unterminated line
	}
	for _, p := range kv {
		if !done[p[0]] {
			missing = append(missing, p[0]+" = "+strconv.Quote(p[1])+eol)
		}
	}
	out = append(out[:headerAt+1], append(missing, out[headerAt+1:]...)...)
	return replaceFile(configPath, []byte(strings.Join(out, "")))
}

// Retry backoff bounds for RetryUntilEnrolled.
const (
	retryMin = 30 * time.Second
	retryMax = 10 * time.Minute
)

// RetryUntilEnrolled keeps calling attempt, with exponential backoff between
// retryMin and retryMax, until it succeeds or ctx ends. It returns the
// successful Result (the zero Result if ctx ended first).
//
// **起動時の 1 回で諦めない。** 以前の設計では、サーバに届かなかった初回登録は
// 次の再起動までやり直されなかった。平文構成ならハートビートで端末は見えるが、
// mTLS 構成（ca_cert あり）では証明書が無い限り**一切接続できない**ので、
// 再起動を待つと端末は無期限に沈黙する。インストーラは client_cert /
// client_key を最初から設定に書いているので、ここで証明書が置かれれば
// 再接続ループの次の試行がそのまま使う。
func RetryUntilEnrolled(ctx context.Context, attempt func(context.Context) (Result, error)) Result {
	return retry(ctx, attempt, retryMin, retryMax)
}

func retry(ctx context.Context, attempt func(context.Context) (Result, error), minWait, maxWait time.Duration) Result {
	wait := minWait
	for {
		select {
		case <-ctx.Done():
			return Result{}
		case <-time.After(wait):
		}
		res, err := attempt(ctx)
		if err == nil {
			return res
		}
		if wait *= 2; wait > maxWait {
			wait = maxWait
		}
		slog.Warn("初回登録の再試行に失敗しました", "retry_in", wait, "error", err)
	}
}
