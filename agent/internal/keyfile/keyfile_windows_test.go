//go:build windows

package keyfile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/keyfile/keyfiletest"
)

// 継承で Users が読めるディレクトリに書いた鍵を、Users が読めないこと
// （2026-09-29、手で作った C:\edr-certs の agent.key を BUILTIN\Users が読めた）。
func TestWriteAtomic_UsersCannotReadKeyInUsersReadableDir(t *testing.T) {
	dir := keyfiletest.UsersReadableDir(t)
	path := filepath.Join(dir, "agent.key")
	if err := WriteAtomic(path, []byte("-----BEGIN PRIVATE KEY-----\n")); err != nil {
		t.Fatal(err)
	}
	keyfiletest.AssertPrivate(t, path)
}

// 継承の ACL を持つ既存の鍵を書き換えたとき、新しい鍵が古い ACL を引き継がないこと
// （証明書の更新は既存の agent.key の上に書く）。
func TestWriteAtomic_ReplacingBroadKeyLeavesPrivateKey(t *testing.T) {
	dir := keyfiletest.UsersReadableDir(t)
	path := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	keyfiletest.AssertPrivate(t, path)
	left, _ := filepath.Glob(filepath.Join(dir, ".agent.key.tmp-*"))
	if len(left) != 0 {
		t.Errorf("一時ファイルが残っています: %v", left)
	}
}

// 既に置かれた広い鍵を、起動時の Audit が絞ること（昇格しているときだけ絞る。
// 昇格していない実行では絞ると自分が読めなくなるので、警告だけで触らない）。
func TestAudit_RestrictsExistingBroadKeyWhenElevated(t *testing.T) {
	dir := keyfiletest.UsersReadableDir(t)
	path := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(path, []byte("hand-made"), 0o600); err != nil {
		t.Fatal(err)
	}
	protected, others, err := inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	if protected || len(others) == 0 {
		t.Fatalf("前提: 手で置いた鍵は継承で広いはず（protected=%v others=%v）", protected, others)
	}

	err = Audit(path)

	if !elevated() {
		if err == nil {
			t.Error("広い鍵を絞らずに残したのに、Audit がエラーを返しません")
		}
		if p2, o2, _ := inspect(path); p2 != protected || len(o2) != len(others) {
			t.Fatalf("昇格していないのに ACL を変えました（others %v → %v）", others, o2)
		}
		t.Skip("昇格していないので、絞る側は確かめられません（管理者として実行してください）")
	}
	if err != nil {
		t.Fatalf("Audit: %v", err)
	}
	protected, others, err = inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	if !protected || len(others) != 0 {
		t.Fatalf("Audit の後も鍵が広いままです（protected=%v others=%v）", protected, others)
	}
}
