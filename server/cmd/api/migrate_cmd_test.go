package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestSubcommandDispatch: k8s の Job（`migrate`）と initContainer
// （`await-migrations`）が渡す引数だけをサブコマンドとして扱い、それ以外の引数では
// これまでどおりサーバとして起動する。
func TestSubcommandDispatch(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"/api-server"}, ""},
		{[]string{"/api-server", "migrate"}, "migrate"},
		{[]string{"/api-server", "await-migrations"}, "await-migrations"},
		{[]string{"/api-server", "--help"}, ""},
		{[]string{"/api-server", "serve"}, ""},
	} {
		if got := subcommand(c.args); got != c.want {
			t.Errorf("subcommand(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}

// TestAwaitMigrationsRefusesAnEmptyDir: MIGRATIONS_DIR を指し間違えて 0 本のとき、
// 「全部当たった」と読んで Pod を上げてはいけない。DB に触る前に 1 で終わる。
func TestAwaitMigrationsRefusesAnEmptyDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runAwaitMigrations(t.Context(), dir, time.Second); code != 1 {
		t.Fatalf("0 本の migration で終了コード %d（1 であるべき）", code)
	}
	if code := runAwaitMigrations(t.Context(), filepath.Join(dir, "missing"), time.Second); code != 1 {
		t.Fatalf("存在しない置き場で終了コード %d（1 であるべき）", code)
	}
}
