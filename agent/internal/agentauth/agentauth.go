// Package agentauth holds the per-agent REST secret (X-Agent-Token).
//
// サーバの agent 向け REST（ハートビート、各種レポート）は、URL の :id と
// この秘密値を結び付けて端末を認証します。秘密値が無いあいだ、:id は
// 「名乗り」でしかなく、届く者は誰でも端末の行を作り、書き換えられました。
//
// 受け取る経路は 2 つです:
//
//   - 登録（gRPC の Enroll）の応答
//   - 移行モードのサーバが、秘密値を持たない端末の最初のハートビートに
//     1 回だけ返すもの
//
// 設定ファイルと同じディレクトリの agent.token に置きます。書くのは
// keyfile.WriteAtomic で、mTLS の鍵と同じく所有者（Windows では SYSTEM と
// Administrators）だけが読めます。
package agentauth

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/edr-platform/agent/internal/keyfile"
)

// Header is the request header the server checks.
const Header = "X-Agent-Token"

// FileName is the token file placed next to the agent config.
const FileName = "agent.token"

var (
	mu    sync.RWMutex
	path  string
	token string
)

// PathFor returns where the token lives for a given config path.
func PathFor(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), FileName)
}

// Init loads the token stored next to configPath. A missing file is not an
// error: the agent then runs without one until the server issues it.
func Init(configPath string) error {
	p := PathFor(configPath)
	b, err := os.ReadFile(p)
	mu.Lock()
	defer mu.Unlock()
	path = p
	if os.IsNotExist(err) {
		token = ""
		return nil
	}
	if err != nil {
		token = ""
		return fmt.Errorf("agent token を読めません (%s): %w", p, err)
	}
	token = strings.TrimSpace(string(b))
	return nil
}

// Token returns the current token, or "" when none is held.
func Token() string {
	mu.RLock()
	defer mu.RUnlock()
	return token
}

// Save persists a newly issued token and makes it current.
//
// 保存に失敗しても、値はメモリに持ち、このプロセスの間は使えるようにします。
// ただし再起動すると失われ、秘密値は 1 回しか発行されないので、呼び出し側は
// 失敗を大きく出してください。
func Save(tok string) error {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return nil
	}
	mu.Lock()
	defer mu.Unlock()
	token = tok
	if path == "" {
		// Init されていない（テストや、設定を持たない一時的な呼び出し）。
		return fmt.Errorf("agent token の保存先が決まっていません（Init 前）")
	}
	return writeAtomic(path, tok)
}

// Apply sets the token header on a request bound for the EDR server.
// No-op while no token is held (the server may be in migration mode).
func Apply(req *http.Request) {
	if t := Token(); t != "" {
		req.Header.Set(Header, t)
	}
}

// SaveFile writes a token next to configPath, and makes it current when the
// process was initialised for that config. Enrollment uses it: `--enroll` runs
// before (and without) Init, and first-run enrollment inside the agent runs
// after it.
func SaveFile(configPath, tok string) error {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return nil
	}
	p := PathFor(configPath)
	mu.Lock()
	defer mu.Unlock()
	if err := writeAtomic(p, tok); err != nil {
		return err
	}
	if path == p {
		token = tok
	}
	return nil
}

// writeAtomic は一時ファイルに書いてから置き換えます。途中で落ちて半端な値が
// 残ると、以後の REST が全部 401 になり、取り戻せません。
//
// 書くのは keyfile.WriteAtomic です。秘密値は mTLS の鍵と同じく、持っていれば
// 端末になりすませるものなので、同じ守り方をします: Linux・macOS は 0600、
// Windows は作る時点から保護された DACL（SYSTEM と Administrators だけ）。
// 以前は os.CreateTemp + Chmod(0600) で、Windows では Chmod が効かず、置き場所の
// ACL を継承して BUILTIN\Users が読めることがありました（agent.key と同じ件）。
func writeAtomic(p, tok string) error {
	if err := keyfile.WriteAtomic(p, []byte(tok)); err != nil {
		return fmt.Errorf("agent token を保存できません: %w", err)
	}
	return nil
}
