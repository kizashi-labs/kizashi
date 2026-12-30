package casigner

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const minTokenLen = 32

func validToken(token string) error {
	if len(token) < minTokenLen {
		return fmt.Errorf("CA_SIGNER_TOKEN が短すぎます（%d 文字以上）", minTokenLen)
	}
	return nil
}

func tokenFile() string {
	if p := os.Getenv("CA_SIGNER_TOKEN_FILE"); p != "" {
		return p
	}
	return DefaultTokenFile
}

// ServerToken is the api side: CA_SIGNER_TOKEN if set, or else the token file,
// created on first start.
//
// **作るのは api。** 既存の配備に .env の追記を求めない（updater が compose を
// 更新したとたん、共有鍵が無くて登録が全部止まる、を避ける）。ファイルは
// api（読み書き）と ingestion（読み取りのみ）だけがマウントするボリュームに置く。
func ServerToken() (string, error) {
	if t := os.Getenv("CA_SIGNER_TOKEN"); t != "" {
		return t, validToken(t)
	}
	return LoadOrCreateToken(tokenFile())
}

// LoadOrCreateToken reads the token at path, or creates one there.
//
// 作るときは一時ファイルに書いてから os.Link で置く。Link は置き先が既に
// あれば失敗するので、同時に 2 つ起動しても片方の値だけが残る。また、
// 書きかけのファイルを ingestion が読むことはない。
func LoadOrCreateToken(path string) (string, error) {
	if t, err := readToken(path); err == nil {
		return t, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)

	dir := filepath.Dir(path)
	// compose ではボリュームの載せ口が既にあるので、作るのは compose の外で
	// 動かすときだけ（api と ingestion が同じ利用者で動く）。
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("共有鍵の置き場を作れません: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return "", fmt.Errorf("共有鍵を書けません: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	// 0644: ingestion のイメージは nobody で動くことがある（deploy の compose）。
	// このボリュームを載せるのは api と ingestion だけ。
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(token + "\n"); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return readToken(path)
		}
		return "", fmt.Errorf("共有鍵を置けません: %w", err)
	}
	return token, nil
}

func readToken(path string) (string, error) {
	// #nosec G304 -- CA_SIGNER_TOKEN_FILE は運用者が compose / 環境変数で指定するパス。
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if err := validToken(t); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

// TokenFromEnv is the ingestion side: CA_SIGNER_TOKEN, or else the file,
// read on first use and then kept (it does not change while the api's
// volume exists).
func TokenFromEnv() func() (string, error) {
	if t := os.Getenv("CA_SIGNER_TOKEN"); t != "" {
		return func() (string, error) { return t, validToken(t) }
	}
	path := tokenFile()
	var mu sync.Mutex
	var cached string
	return func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if cached != "" {
			return cached, nil
		}
		t, err := readToken(path)
		if err != nil {
			return "", err
		}
		cached = t
		return t, nil
	}
}
