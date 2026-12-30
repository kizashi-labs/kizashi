package updater

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/license"
)

// ─── サーバのイメージの署名付き一覧（images.json） ──────────────────────
//
// updater は docker.sock を持つ（docker-compose.yml の注記。B8 で非 root 化
// しないと決めた）。だから**updater が起動したイメージは、ホストの root と
// 同じことができる。**
//
// それまでの updater は承認された版の**タグ**（`…-server-api:1.4.60`）を
// `docker compose pull` して入れ替えるだけだった。タグは書き換えられる。GHCR の
// 書き込み権（packages: write を持つワークフロー・漏れた PAT）があれば、
// 同じ名前のタグに別の中身を置け、updater はそれを黙って引いて動かす
// （2026-12-18 見直し B17）。
//
// エージェントの配布（release.json、台帳 P1-9）と同じ形で塞ぐ:
//
//	images.json      … 版と、サービスごとのイメージのダイジェスト（sha256:…）
//	images.json.sig  … images.json に対するベンダ鍵のデタッチ署名
//
// ★**署名するのは一覧だけ。** イメージの中身はダイジェスト（内容のハッシュ）が
// 決める。updater はタグを引かず、**署名された一覧のダイジェストで引き**、
// それに版のタグを付けてから、compose には `--pull never` で起動させる
// （applier.go の pullVerifiedImages）。
//
// 鍵は release.json・バンドル・ライセンスと**同じ**ベンダ鍵（license.VerifyDetached）。
// 秘密鍵はサーバにも CI にも無い。署名は利用者が USB の鍵で行う
// （`releasegen --images-sign`。docs/ops/サーバイメージの署名.md）。

// ImageManifestSchemaVersion は images.json の形式版。
const ImageManifestSchemaVersion = 1

const (
	ImageManifestName    = "images.json"
	ImageManifestSigName = "images.json.sig"
)

// imageManifestVerify は license.VerifyDetached。テストが使い捨ての鍵で**同じ
// 検証コード**を通すためだけに差し替える（bundleVerify と同じ作法。検証を
// 飛ばす経路は作らない）。
var imageManifestVerify = license.VerifyDetached

// ImageDigest は 1 サービス分のイメージ。
type ImageDigest struct {
	// Service は compose のサービス名（api / detection / ingestion / frontend）。
	Service string `json:"service"`
	// Image はタグもダイジェストも付けないリポジトリ名
	// （ghcr.io/<owner>/edr-platform-server-api）。照合には最後の区切りの名前だけを
	// 使う —— 顧客がミラー（別のレジストリ）から引いても、ダイジェストは同じだから。
	Image string `json:"image"`
	// Digest は `docker buildx` が push したマニフェスト（またはインデックス）の
	// ダイジェスト。`sha256:` + 64 桁の小文字 16 進。
	Digest string `json:"digest"`
}

// ImageManifest は images.json の中身。
type ImageManifest struct {
	SchemaVersion int    `json:"schema_version"`
	Version       string `json:"version"`
	// Commit は組んだコミット（docker.yml の github.sha）。照合には使わない。
	// 「署名した一覧がどのコミットのものか」を署名する人が確かめるため。
	Commit    string        `json:"commit,omitempty"`
	CreatedAt time.Time     `json:"created_at"`
	Images    []ImageDigest `json:"images"`
	// SignedBy / SignedAt は誰が署名したか（release.json と同じ）。images.json は
	// 新しい形式で古い読み手が居ないので、**署名者の記載を必須にする**。
	SignedBy string     `json:"signed_by,omitempty"`
	SignedAt *time.Time `json:"signed_at,omitempty"`
}

var (
	imageDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// リポジトリ名: レジストリ（ポート可）とパス。タグ（:x）・ダイジェスト（@）・
	// 空白・変数（$）は含まない。
	imageRepoRe = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+$`)
	// 1 語目だけ（`ghcr.io` のようなホスト名を含む）。
	imageServiceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
)

// ImageVerifyError は、署名付き一覧で照合できなかった理由。Reason は指標
// （edr_updater_image_verification_total の reason）にそのまま出る。
type ImageVerifyError struct {
	Reason string
	Err    error
}

func (e *ImageVerifyError) Error() string { return "[" + e.Reason + "] " + e.Err.Error() }
func (e *ImageVerifyError) Unwrap() error { return e.Err }

// 照合に失敗した理由。指標のラベルの値なので、増やすときは少なく保つこと。
const (
	ImageVerifyManifestUnavailable = "manifest_unavailable" // 一覧か署名を取れない（リリースに無い）
	ImageVerifySignature           = "signature"            // 署名が合わない
	ImageVerifyMalformed           = "malformed"            // 形式が読めない・必須項目が無い
	ImageVerifyVersionMismatch     = "version_mismatch"     // 別の版の一覧（再生）
	ImageVerifyServiceMissing      = "service_missing"      // 入れ替えるサービスが一覧に無い
	ImageVerifyRepositoryMismatch  = "repository_mismatch"  // compose のイメージ名と一覧が違う
	ImageVerifyPullFailed          = "pull_failed"          // ダイジェストで引けない・タグを付けられない
	ImageVerifyDigestMismatch      = "digest_mismatch"      // 付けたタグの中身が署名されたダイジェストではない
	ImageVerifyNotConfigured       = "not_configured"       // 一覧の取得元が無い
)

func imageVerifyErr(reason string, format string, args ...any) error {
	return &ImageVerifyError{Reason: reason, Err: fmt.Errorf(format, args...)}
}

// ImageVerifyReason は err の理由を返す（照合の失敗でなければ "other"）。
func ImageVerifyReason(err error) string {
	var ve *ImageVerifyError
	if errors.As(err, &ve) {
		return ve.Reason
	}
	return "other"
}

// ParseImageManifest は images.json を検証して返す。
//
// 順序は OpenBundle と同じで、**署名が先**。署名の前に中身を読んで判断すると、
// 攻撃者が書いた一覧を信じることになる。
//
//  1. 署名（ベンダ鍵）
//  2. 形式（未知の項目を拒む・形式版）
//  3. 版（承認された版と同じか —— 過去の正規の一覧を再生させない）
//  4. 各エントリの形・重複・署名者の記載
func ParseImageManifest(raw, sig []byte, wantVersion string) (ImageManifest, error) {
	if err := imageManifestVerify(raw, strings.TrimSpace(string(sig))); err != nil {
		return ImageManifest{}, imageVerifyErr(ImageVerifySignature, "%s の署名を検証できません: %v", ImageManifestName, err)
	}
	var m ImageManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return ImageManifest{}, imageVerifyErr(ImageVerifyMalformed, "%s を解釈できません: %v", ImageManifestName, err)
	}
	if m.SchemaVersion != ImageManifestSchemaVersion {
		return ImageManifest{}, imageVerifyErr(ImageVerifyMalformed,
			"%s の形式版 %d は読めません（この updater は %d）", ImageManifestName, m.SchemaVersion, ImageManifestSchemaVersion)
	}
	if got, want := stripVPrefix(m.Version), stripVPrefix(wantVersion); got == "" || got != want {
		return ImageManifest{}, imageVerifyErr(ImageVerifyVersionMismatch,
			"%s は版 %q の一覧です（承認された版は %q）", ImageManifestName, m.Version, wantVersion)
	}
	if err := m.validateEntries(); err != nil {
		return ImageManifest{}, imageVerifyErr(ImageVerifyMalformed, "%s: %v", ImageManifestName, err)
	}
	if strings.TrimSpace(m.SignedBy) == "" || m.SignedAt == nil {
		return ImageManifest{}, imageVerifyErr(ImageVerifyMalformed,
			"%s に署名者の記載（signed_by / signed_at）がありません。`releasegen --images-sign --by` で署名してください", ImageManifestName)
	}
	return m, nil
}

// ValidateEntries は署名する前（releasegen）にも同じ規則で形を確かめるために公開する。
func (m ImageManifest) ValidateEntries() error { return m.validateEntries() }

func (m ImageManifest) validateEntries() error {
	if len(m.Images) == 0 {
		return errors.New("イメージが 1 件もありません")
	}
	seen := map[string]struct{}{}
	for _, img := range m.Images {
		if !imageServiceRe.MatchString(img.Service) {
			return fmt.Errorf("サービス名 %q は読めません", img.Service)
		}
		if _, dup := seen[img.Service]; dup {
			return fmt.Errorf("サービス %q が 2 回あります（どちらが本物か決められません）", img.Service)
		}
		seen[img.Service] = struct{}{}
		if !imageRepoRe.MatchString(img.Image) {
			return fmt.Errorf("%s: イメージ名 %q はタグもダイジェストも付けないリポジトリ名にしてください", img.Service, img.Image)
		}
		if !imageDigestRe.MatchString(img.Digest) {
			return fmt.Errorf("%s: ダイジェスト %q は sha256:<64 桁の小文字 16 進> にしてください", img.Service, img.Digest)
		}
	}
	return nil
}

// Lookup はサービスのエントリを返す。
func (m ImageManifest) Lookup(service string) (ImageDigest, bool) {
	for _, img := range m.Images {
		if img.Service == service {
			return img, true
		}
	}
	return ImageDigest{}, false
}

// MarshalImageManifest は署名の対象になるバイト列を作る（release.json と同じ整形）。
func MarshalImageManifest(m ImageManifest) ([]byte, error) {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
