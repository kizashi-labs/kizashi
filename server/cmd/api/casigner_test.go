package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 新しい配備では CA がまだ無い。**署名口を起動した時点で在ること。**
//
// 作る処理が wire_noncore.go だけにあったため、その中身を持たない公開版
// （スタブに差し替わる）では誰も作らず、ingestion が「CA証明書を署名口から受け取れません」で
// 再起動を繰り返した（2026-12-29 の起動試験）。
func TestStartCASignerCreatesTheCAOnAFreshDeployment(t *testing.T) {
	dir := t.TempDir()
	certDir := filepath.Join(dir, "certs")
	t.Setenv("CERT_DIR", certDir)
	t.Setenv("CA_CERT_FILE", "")
	t.Setenv("CA_KEY_FILE", "")
	t.Setenv("CA_SIGNER_ADDR", "127.0.0.1:0")
	t.Setenv("CA_SIGNER_TOKEN_FILE", filepath.Join(dir, "token"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startCASigner(ctx, nil)

	if _, _, _, err := store.LoadAgentCA(filepath.Join(certDir, "ca.crt"), filepath.Join(certDir, "ca.key")); err != nil {
		t.Fatalf("署名口を起動しても CA が使えません: %v", err)
	}
	before, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}

	// 2 回目の起動で作り直さない（作り直すと、配った全端末の証明書が無効になる）。
	startCASigner(ctx, nil)
	after, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("再起動で CA を作り直しています")
	}
}

// 運用者が場所を指定した CA は、無くても勝手に作らない（別の CA で署名を始めない）。
func TestStartCASignerDoesNotInventAnOperatorCA(t *testing.T) {
	dir := t.TempDir()
	certDir := filepath.Join(dir, "certs")
	t.Setenv("CERT_DIR", certDir)
	t.Setenv("CA_CERT_FILE", filepath.Join(dir, "own.crt"))
	t.Setenv("CA_KEY_FILE", filepath.Join(dir, "own.key"))
	t.Setenv("CA_SIGNER_ADDR", "127.0.0.1:0")
	t.Setenv("CA_SIGNER_TOKEN_FILE", filepath.Join(dir, "token"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startCASigner(ctx, nil)

	for _, f := range []string{filepath.Join(certDir, "ca.crt"), filepath.Join(dir, "own.crt")} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("指定された CA が無いのに %s を作っています（err=%v）", f, err)
		}
	}
}
