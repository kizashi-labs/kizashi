//go:build windows

package enrollment

import (
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/keyfile/keyfiletest"
)

// 登録で作る鍵を、継承で Users が読めるディレクトリ（手で作った C:\edr-certs、
// `--enroll` で指した別のディレクトリ）に置いても、Users が読めないこと。
// 2026-09-29 に検証端末 2 台で、この形の agent.key を BUILTIN\Users が読めた。
func TestLoadOrCreateKey_KeyIsPrivateInUsersReadableDir(t *testing.T) {
	path := filepath.Join(keyfiletest.UsersReadableDir(t), KeyFile)
	if _, err := LoadOrCreateKey(path); err != nil {
		t.Fatal(err)
	}
	keyfiletest.AssertPrivate(t, path)

	// 絞った後も、書いた本人（サービスなら SYSTEM）は鍵を読み戻せること。
	// 読めないと、次の起動で鍵を作り直し、サーバからは別の端末に見える。
	if _, err := LoadOrCreateKey(path); err != nil {
		t.Fatalf("書いた鍵を読み戻せません: %v", err)
	}
}
