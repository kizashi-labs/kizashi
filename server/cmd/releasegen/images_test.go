package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/updater"
)

func writeUnsignedImages(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	m := updater.ImageManifest{
		SchemaVersion: updater.ImageManifestSchemaVersion,
		Version:       version,
		Commit:        strings.Repeat("a", 40),
		CreatedAt:     time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC),
		Images: []updater.ImageDigest{
			{Service: "api", Image: "ghcr.io/example/edr-platform-server-api", Digest: "sha256:" + strings.Repeat("1", 64)},
		},
	}
	raw, err := updater.MarshalImageManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, updater.ImageManifestName), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// 署名したバイト列がそのまま書かれ、署名者が入り、署名と一致すること。
func TestSignImages_WritesVerifiablePairWithSigner(t *testing.T) {
	priv, err := license.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := writeUnsignedImages(t, "1.4.60")
	m, err := readImageManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := signImages(dir, m, priv, " tester "); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, updater.ImageManifestName))
	sig, _ := os.ReadFile(filepath.Join(dir, updater.ImageManifestSigName))
	if err := license.VerifyDetachedWith(&priv.PublicKey, raw, strings.TrimSpace(string(sig))); err != nil {
		t.Fatalf("書いた一覧と署名が一致しない: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"signed_by": "tester"`)) || !bytes.Contains(raw, []byte(`"signed_at"`)) {
		t.Fatalf("署名者が入っていない: %s", raw)
	}

	// 本番の鍵で検査すると、使い捨ての鍵の署名は落ちる（検査が本番鍵を使っている証拠）。
	var out bytes.Buffer
	if rc := runImagesCheck(&out, dir, "1.4.60"); rc != 1 || !strings.Contains(out.String(), "signature") {
		t.Fatalf("rc=%d out=%s", rc, out.String())
	}
}

// main の手動配備（main-<sha>）の一覧には署名させない。
func TestReadImageManifest_RejectsNonSemverVersion(t *testing.T) {
	dir := writeUnsignedImages(t, "main-758ea1e")
	if _, err := readImageManifest(dir); err == nil {
		t.Fatal("main-<sha> の一覧を受け付けた")
	}
}
