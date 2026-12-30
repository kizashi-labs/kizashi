package natsstream

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPassword_PrefersFileAndTrimsNewline(t *testing.T) {
	f := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(f, []byte("test-nats-pw-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NATS_PASSWORD_FILE", f)
	t.Setenv("NATS_PASSWORD", "test-nats-pw-from-env")
	got, err := password()
	if err != nil {
		t.Fatal(err)
	}
	if got != "test-nats-pw-from-file" {
		t.Fatalf("password() = %q（ファイルを優先し、末尾の改行を落とすこと）", got)
	}
}

func TestPassword_FallsBackToEnv(t *testing.T) {
	t.Setenv("NATS_PASSWORD_FILE", "")
	t.Setenv("NATS_PASSWORD", "test-nats-pw-from-env")
	got, err := password()
	if err != nil || got != "test-nats-pw-from-env" {
		t.Fatalf("password() = %q, %v", got, err)
	}
}

// ファイルが指定されているのに読めない・空なら、空のパスワードで繋がずに失敗を返す。
func TestPassword_MissingOrEmptyFileIsAnError(t *testing.T) {
	t.Setenv("NATS_PASSWORD", "test-nats-pw-from-env")
	t.Setenv("NATS_PASSWORD_FILE", filepath.Join(t.TempDir(), "absent"))
	if _, err := password(); err == nil {
		t.Error("無いファイルでエラーになりませんでした")
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NATS_PASSWORD_FILE", empty)
	if _, err := password(); err == nil {
		t.Error("空のファイルでエラーになりませんでした")
	}
}
