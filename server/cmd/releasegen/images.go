package main

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/updater"
)

// ─── サーバのイメージの一覧（images.json）に署名する ────────────────
//
// updater はタグではなく、ここで署名した一覧のダイジェストでイメージを引く
// （server/internal/updater/image_manifest.go。2026-12-18 見直し B17）。
//
// 一覧そのものは docker.yml の `image-manifest` ジョブが、push した 4 つの
// イメージのダイジェストから組む（鍵は CI に無いので、そこでは署名しない）。
// 利用者が鍵のある機械でそれを落とし、ここで署名して、2 つをリリースに上げる。
// 手順は docs/ops/サーバイメージの署名.md。
//
//	go run ./cmd/releasegen --images-sign <dir> --priv E:\edr-key\priv.enc.pem --by "<名前>"
//	go run ./cmd/releasegen --images-check <dir> --version 1.4.60

// readImageManifest は dir/images.json を未署名の状態で読み、形を確かめる。
func readImageManifest(dir string) (updater.ImageManifest, error) {
	path := filepath.Join(dir, updater.ImageManifestName)
	// #nosec G304 -- dir は運用者が渡すディレクトリ、ファイル名は固定。
	raw, err := os.ReadFile(path)
	if err != nil {
		return updater.ImageManifest{}, fmt.Errorf("%s を読めません: %w", path, err)
	}
	var m updater.ImageManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return updater.ImageManifest{}, fmt.Errorf("%s を解釈できません: %w", path, err)
	}
	if m.SchemaVersion != updater.ImageManifestSchemaVersion {
		return updater.ImageManifest{}, fmt.Errorf("%s の形式版 %d は扱えません（%d）", path, m.SchemaVersion, updater.ImageManifestSchemaVersion)
	}
	// updater と同じ版の規則（1.2.3 の形）。main の手動配備（main-<sha>）の一覧に
	// 署名すると、どの承認された版とも一致しないので updater は必ず断る。
	if err := updater.ValidateReleaseVersion(m.Version); err != nil {
		return updater.ImageManifest{}, err
	}
	if err := m.ValidateEntries(); err != nil {
		return updater.ImageManifest{}, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

// previewImages は鍵を読む（パスフレーズを尋ねる）前に、何に署名するかを出す。
// 一覧は鍵の無い所（CI）で作られるので、取り違えに気づける場所はここしかない。
func previewImages(w io.Writer, m updater.ImageManifest) {
	commit := m.Commit
	if commit == "" {
		commit = "（記載なし）"
	}
	_, _ = fmt.Fprintf(w, "署名するイメージ一覧: 版 %s（%d 件）commit=%s\n", m.Version, len(m.Images), commit)
	for _, img := range m.Images {
		_, _ = fmt.Fprintf(w, "  %-10s %s@%s\n", img.Service, img.Image, img.Digest)
	}
	_, _ = fmt.Fprintln(w, "  版とコミットが配るつもりのタグのものか確かめてから、パスフレーズを打ってください。")
}

// signImages は署名者を書き込んで署名し、images.json と images.json.sig を書く。
// 鍵は呼び出し側が先に読んで渡す（読み込みに落ちたときに片方だけ書き換わらないように）。
func signImages(dir string, m updater.ImageManifest, priv *ecdsa.PrivateKey, by string) error {
	now := time.Now().UTC()
	m.SignedBy = strings.TrimSpace(by)
	m.SignedAt = &now
	raw, err := updater.MarshalImageManifest(m)
	if err != nil {
		return fmt.Errorf("一覧を書けません: %w", err)
	}
	sig, err := license.SignDetached(priv, raw)
	if err != nil {
		return fmt.Errorf("署名に失敗しました: %w", err)
	}
	if err := writeSignedPairNamed(dir, updater.ImageManifestName, updater.ImageManifestSigName, raw, []byte(sig+"\n")); err != nil {
		return err
	}
	fmt.Printf("署名者を記録しました: %s（%s）\n", m.SignedBy, now.Format(time.RFC3339))
	fmt.Println("★ リリースへ上げるのは 2 つです（--by が images.json を書き換えました）:")
	fmt.Printf("    %s\n", filepath.Join(dir, updater.ImageManifestName))
	fmt.Printf("    %s\n", filepath.Join(dir, updater.ImageManifestSigName))
	fmt.Println("  片方だけ上げると、updater はその版を入れ替えずに止まります（reason=signature）。")
	return nil
}

// runImagesCheck は updater と同じ関数（ParseImageManifest、本番のベンダ鍵）で検査する。
func runImagesCheck(w io.Writer, dir, version string) int {
	if version == "" {
		_, _ = fmt.Fprintln(w, "--images-check には --version が要ります")
		return 2
	}
	// #nosec G304 -- dir は運用者が渡すディレクトリ、ファイル名は固定。
	raw, err := os.ReadFile(filepath.Join(dir, updater.ImageManifestName))
	if err != nil {
		_, _ = fmt.Fprintf(w, "NG: %v\n", err)
		return 1
	}
	// #nosec G304 -- 同上。
	sig, err := os.ReadFile(filepath.Join(dir, updater.ImageManifestSigName))
	if err != nil {
		_, _ = fmt.Fprintf(w, "NG: %v\n", err)
		return 1
	}
	m, err := updater.ParseImageManifest(raw, sig, version)
	if err != nil {
		_, _ = fmt.Fprintf(w, "NG: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(w, "OK: 版 %s の images.json は updater が受け付けます（署名者 %s、%d 件）\n", m.Version, m.SignedBy, len(m.Images))
	return 0
}
