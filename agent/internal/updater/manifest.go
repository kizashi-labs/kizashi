package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/vendorsig"
)

// ─── 署名付きリリースマニフェスト ────────────────────────────────────────
//
// 自動更新は長らく「バイナリを落として SHA-256 を照合する」だけだった。その期待値は
// **バイナリと同じサーバから同じ経路で**配られるので、証明できるのは「転送中に
// 壊れていないこと」だけで、「誰が作ったか」ではない。配布サーバを取られた攻撃者は
// バイナリと期待値を両方差し替えれば検証を通過でき、その先には SYSTEM / root で
// 常駐するプロセスがある（台帳 P1-9）。
//
// ここで入れるのは、閉域向けオフラインバンドル（server/internal/updater/bundle.go）が
// 既に採っている形と同じものである:
//
//	release.json      … 版と、配布物ごとの SHA-256 の一覧
//	release.json.sig  … release.json に対するデタッチ署名（ベンダ秘密鍵）
//
// ★ **署名するのは一覧だけ**で、個々のバイナリの真正性は一覧の中の SHA-256 で
// 担保する。バイナリごとに署名を付ける形にすると「署名の付いていない配布物が
// 紛れていても気づけない」——検証は必ず**署名された一覧**を起点にする。
//
// これで守れるのは2回目以降の自動更新だけである。初回インストールは同じサーバから
// 降ってくるスクリプトが起点なので、この仕組みでは閉じられない（OS のコード署名が要る）。
// 範囲は台帳 P1-9 に明記してある。

// ReleaseManifestSchemaVersion は release.json の形式版。読めない形式を推測で
// 解釈せず拒否するためにある。バンドル側 (bundleSchemaVersion) と同じ考え方。
const ReleaseManifestSchemaVersion = 1

// manifestVerify is vendorsig.Verify, indirected so tests can run the same
// verification against an ephemeral key.
//
// ベンダ鍵を差し替える API を本番側に生やすと、その1関数が署名検証全体の抜け道に
// なる。テストは**検証を無効化するのではなく、同じ検証コードを別の鍵で通す**
// （server/internal/updater/bundle.go の bundleVerify と同じ方針）。
var manifestVerify = vendorsig.Verify

// ReleaseArtifact is one distributable file and the digest the manifest commits to.
type ReleaseArtifact struct {
	Filename string `json:"filename"`
	Binary   string `json:"binary"`   // "agent" | "watchdog"
	Platform string `json:"platform"` // "linux" | "windows" | "darwin"
	Arch     string `json:"arch"`     // "amd64" | "arm64"
	Variant  string `json:"variant"`  // "" | "ebpf" | "prevention" | "esf"
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
}

// ReleaseManifest is the signed description of one release's distributables.
type ReleaseManifest struct {
	SchemaVersion int               `json:"schema_version"`
	Version       string            `json:"version"`
	CreatedAt     time.Time         `json:"created_at"`
	Notes         string            `json:"notes,omitempty"`
	Artifacts     []ReleaseArtifact `json:"artifacts"`

	// AllowDowngrade / DowngradeNotAfter は**正当なロールバックのための穴**です。
	// 既定では端末は版の降格を拒否します（downgrade.go）。この 2 つは署名対象なので
	// 攻撃者には付けられず、過去のマニフェストには存在しないので再生攻撃は落ちます。
	//
	// **`omitempty` である理由**: 通常のリリースでは出力に現れないので、release.json の
	// バイト列は今までと 1 バイトも変わりません。この変更より古いエージェントは
	// `DisallowUnknownFields` で未知の項目を拒むため、**降格許可付きマニフェストだけ**
	// 読めなくなります —— その場合そのエージェントは更新を見送るので、倒れ方は安全側です。
	AllowDowngrade    bool       `json:"allow_downgrade,omitempty"`
	DowngradeNotAfter *time.Time `json:"downgrade_not_after,omitempty"`

	// SignedBy / SignedAt は**誰がこの一覧に署名したか**の記録です。
	//
	// 署名はこの仕組みで最も信頼の重い操作なのに、**記録が 1 つもありません
	// でした**（2026-09-24 に判明）。`releasegen --sign` は何も残さず、
	// `.sig` が 1 つ増える以外に痕跡がありません。実際「誰も署名していない
	// はずなのに署名が更新されている」状態になり、追跡できませんでした。
	// 秘密鍵は 1 台の開発機のリポジトリ直下にあり、**そこで動く任意の主体が
	// いつでも署名できます**。機械は 1 台でも、主体は多数です。
	//
	// ★**署名対象に入れるのが要点です。** 別ファイル（sign.log など）に
	// 書くだけだと署名と記録が別物になり、片方だけ偽れます。ここに置けば
	// 改竄は署名検証で落ちます。
	//
	// ★**`omitempty` を外さないでください。** 端末側は
	// `DisallowUnknownFields` で未知の項目を拒みます（manifest.go の
	// fetchSignedManifest）。この 2 つが常に出力されると、**この変更より
	// 古いエージェントは 1 台残らず更新できなくなります** —— しかも更新の
	// 経路がこれ自身なので、**新しいエージェントを配ることもできません**。
	// 詳しくは docs/ops/リリース署名手順.md の「署名者の記録」。
	SignedBy string     `json:"signed_by,omitempty"`
	SignedAt *time.Time `json:"signed_at,omitempty"`
}

// Find returns the artifact matching the requested identity, or false.
//
// 完全一致でしか返さない。variant が食い違ったときに既定ビルドで代用する、と
// いった寛容さを入れると、防御版のエージェントが静かに telemetry のみのビルドへ
// 落ちる経路が復活する（それを塞いだのが #681）。
func (m *ReleaseManifest) Find(binary, platform, arch, variant string) (ReleaseArtifact, bool) {
	for _, a := range m.Artifacts {
		if a.Binary == binary && a.Platform == platform && a.Arch == arch && a.Variant == variant {
			return a, true
		}
	}
	return ReleaseArtifact{}, false
}

// fetchSignedManifest downloads release.json and its detached signature, verifies
// the signature over the exact bytes received, and returns the parsed manifest.
//
// 検証の順序には意味がある:
//
//  1. 署名 — この一覧が我々のものであることを先に確定させる
//  2. 形式版 — 読めないものを半分だけ適用せず拒否する
//  3. 中身
//
// 署名より先に中身を見ると、攻撃者が用意した一覧を根拠に判断することになる。
func (u *Updater) fetchSignedManifest(ctx context.Context) (*ReleaseManifest, error) {
	raw, err := u.getBytes(ctx, u.serverURL+"/api/v1/agents/release-manifest")
	if err != nil {
		return nil, fmt.Errorf("リリースマニフェストを取得できません: %w", err)
	}
	sig, err := u.getBytes(ctx, u.serverURL+"/api/v1/agents/release-manifest.sig")
	if err != nil {
		return nil, fmt.Errorf("リリースマニフェストの署名を取得できません: %w", err)
	}

	return ParseSignedManifest(raw, sig)
}

// ParseSignedManifest は release.json とその署名を検証して読む。
//
// 自動更新 (fetchSignedManifest) と手での入れ替え (`edr-agent install-binary
// --manifest`) が同じ門を通るために切り出してある。**検証の門を 2 か所に書くと、
// 片方だけが緩む**（downloadVerified の注記と同じ理由）。
func ParseSignedManifest(raw, sig []byte) (*ReleaseManifest, error) {
	if err := manifestVerify(raw, strings.TrimSpace(string(sig))); err != nil {
		return nil, fmt.Errorf("リリースマニフェストの署名を検証できません: %w", err)
	}

	var m ReleaseManifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("リリースマニフェストの内容が不正です: %w", err)
	}
	if m.SchemaVersion != ReleaseManifestSchemaVersion {
		return nil, fmt.Errorf("対応していないマニフェスト形式です (schema_version=%d, 対応=%d)",
			m.SchemaVersion, ReleaseManifestSchemaVersion)
	}
	if strings.TrimSpace(m.Version) == "" {
		return nil, fmt.Errorf("リリースマニフェストに version がありません")
	}
	return &m, nil
}

// getBytes performs a GET and returns the body, capped so a hostile or broken
// server cannot exhaust memory on what should be a small file.
func (u *Updater) getBytes(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("サーバが %d を返しました", resp.StatusCode)
	}
	// マニフェストも署名も数 KB に収まる。上限は「壊れた応答で落ちない」ためで、
	// 攻撃の防止ではない（真正性は署名が見る）。
	const maxManifestBytes = 1 << 20
	return io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes))
}
