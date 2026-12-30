//go:build windows

package agentauth

import (
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/keyfile/keyfiletest"
)

// REST の秘密値（agent.token）を、置き場所の ACL を継承して Users が読めないこと。
// 以前は os.CreateTemp + Chmod(0600) で書いており、Windows では Chmod が効かず、
// mTLS の鍵（agent.key）と同じく BUILTIN\Users が読めた。
//
// 書く経路は 2 つ: 登録の応答を置く SaveFile と、ハートビートで受け取ったものを
// 置く Save。どちらも見る。
func TestSaveFile_TokenIsPrivateInUsersReadableDir(t *testing.T) {
	dir := keyfiletest.UsersReadableDir(t)
	cfg := filepath.Join(dir, "agent.toml")
	if err := SaveFile(cfg, "tok-enroll"); err != nil {
		t.Fatal(err)
	}
	keyfiletest.AssertPrivate(t, PathFor(cfg))
}

func TestSave_TokenIsPrivateInUsersReadableDir(t *testing.T) {
	dir := keyfiletest.UsersReadableDir(t)
	cfg := filepath.Join(dir, "agent.toml")
	if err := Init(cfg); err != nil {
		t.Fatal(err)
	}
	if err := Save("tok-heartbeat"); err != nil {
		t.Fatal(err)
	}
	keyfiletest.AssertPrivate(t, PathFor(cfg))
	// 書いた本人（このテスト）が読み戻せること。読めなければ再起動で秘密値を失う。
	if err := Init(cfg); err != nil || Token() != "tok-heartbeat" {
		t.Fatalf("読み戻し: %q %v", Token(), err)
	}
}
