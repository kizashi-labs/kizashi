package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ─── 署名付きリリースマニフェスト（エージェント配布） ────────────────────
//
// オフラインバンドル（bundle.go）が閉域向けに解いていたのと同じ問題を、通常の
// オンライン配布経路にも適用する。
//
// それまでエージェントの自動更新は、バイナリと期待 SHA-256 を**同じサーバから
// 同じ経路で**受け取っていた。チェックサムが証明するのは「転送中に壊れていない
// こと」だけで、「誰が作ったか」ではない。配布サーバを取られればどちらも差し替え
// られる。その先には SYSTEM / root で常駐するプロセスがある（台帳 P1-9）。
//
// ★ 署名するのは一覧（release.json）だけ。個々のバイナリの真正性は一覧の中の
// SHA-256 が担保する。バイナリごとに署名を付ける形にすると「署名の付いていない
// 配布物が紛れていても気づけない」——検証は必ず署名された一覧を起点にする。
//
// 秘密鍵はサーバにもCIにも無い。生成するのは `cmd/releasegen`（licensegen /
// bundlegen と同じ鍵・同じ運用）で、サーバはできあがったファイルを配るだけである。

// ReleaseManifestSchemaVersion は release.json の形式版。
// **agent/internal/updater/manifest.go の同名定数と一致していること。**
const ReleaseManifestSchemaVersion = 1

const (
	ReleaseManifestName    = "release.json"
	ReleaseManifestSigName = "release.json.sig"
)

// ReleaseArtifact is one distributable file and the digest the manifest commits to.
//
// JSON のキーは agent 側の同名構造体と一致していなければならない。agent は
// DisallowUnknownFields で読むので、ここにフィールドを足すと**古い agent が
// マニフェストを読めなくなり更新が止まる**。追加は schema version を上げるか、
// agent 側の更新が行き渡ってからにすること。testdata の golden がこの一致を見る。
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
	// 端末は既定で版の降格を拒否します（agent/internal/updater/downgrade.go）。
	// 過去のマニフェストにはこの項目が無いので、再生攻撃は落ちます。
	//
	// `omitempty` なので、通常のリリースでは出力に現れません —— release.json の
	// バイト列はこの変更の前後で 1 バイトも変わりません。降格許可を付けたときだけ
	// 現れ、この変更より古いエージェントはそれを拒否します（更新を見送る＝安全側）。
	//
	// **期限は必須です。** 端末側は期限のない降格許可を受け付けません。一度出した
	// 許可が永久に再生可能な鍵になるからです。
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
// 落ちる経路が復活する（それを塞いだのが #681）。agent 側の同名メソッドと
// 同じ規則であること。
func (m *ReleaseManifest) Find(binary, platform, arch, variant string) (ReleaseArtifact, bool) {
	for _, a := range m.Artifacts {
		if a.Binary == binary && a.Platform == platform && a.Arch == arch && a.Variant == variant {
			return a, true
		}
	}
	return ReleaseArtifact{}, false
}

// releaseFilenameRe decomposes a distributable's filename into its identity.
//
//	edr-agent-linux-amd64                  → agent  linux  amd64  ""
//	edr-agent-linux-amd64-ebpf             → agent  linux  amd64  "ebpf"
//	edr-agent-darwin-arm64-esf             → agent  darwin arm64  "esf"
//	edr-agent-windows-amd64.exe            → agent  windows amd64 ""
//	edr-agent-windows-amd64-prevention.exe → agent  windows amd64 "prevention"
//	edr-watchdog-windows-amd64.exe         → watchdog windows amd64 ""
//
// 命名は download_handler.go の binaryFilename が組み立てる規則と同じ。ここが
// ずれると「マニフェストには載っているのに配信名と違う」= 全台で更新が止まる
// ので、release_test.go で両者を突き合わせている。
var releaseFilenameRe = regexp.MustCompile(
	`^edr-(agent|watchdog)-(linux|windows|darwin)-(amd64|arm64)(?:-(ebpf|esf|prevention))?(\.exe)?$`)

// ParseReleaseFilename returns the identity encoded in a distributable's name.
func ParseReleaseFilename(name string) (a ReleaseArtifact, ok bool) {
	m := releaseFilenameRe.FindStringSubmatch(name)
	if m == nil {
		return ReleaseArtifact{}, false
	}
	// windows のみ .exe。それ以外に .exe が付いていたら命名規則から外れている。
	if (m[5] == ".exe") != (m[2] == "windows") {
		return ReleaseArtifact{}, false
	}
	return ReleaseArtifact{
		Filename: name,
		Binary:   m[1],
		Platform: m[2],
		Arch:     m[3],
		Variant:  m[4],
	}, true
}

// ValidateReleaseVersion は、署名する一覧の版をエージェントが読めるかを確かめます。
//
// **エージェントは `1.2.3` の形でない版の一覧を受け取りません**
// （agent/internal/updater/downgrade.go の checkNotADowngrade が
// 「マニフェストの版を解釈できません」で更新を中止する）。ここで止めないと、
// 署名は成功し、サーバも配れる（deliverable=1）と言うのに、全端末が更新を
// 拒否する —— 外からは正常に見える停止になります。
//
// 実際に踏みかけたのは main の手動配備（docker.yml の workflow_dispatch）で、
// イメージの版が `main-<sha>` になり、api が作り直した配布物を
// `.staged/main-<sha>/` に置きます。手順書どおり置き場の名前を --version に
// 渡すと、この形の版に署名することになります（2026-10-15）。
//
// 規則はエージェント側の parseSemver と同じ（先頭の v と `-rc1` などの接尾辞は落とす）。
func ValidateReleaseVersion(version string) error {
	if _, err := parseSemver(version); err != nil {
		return fmt.Errorf("版 %q はエージェントが読めない形です（1.2.3 の形が要ります）: %v。"+
			"この版に署名すると、全端末が「マニフェストの版を解釈できません」で更新を中止します。"+
			"main の手動配備でできた置き場（.staged/main-<sha>/）には署名せず、"+
			"v1.2.3 のタグからビルドした置き場に署名してください", strings.TrimSpace(version), err)
	}
	return nil
}

// BuildReleaseManifest scans dir for agent/watchdog distributables and returns an
// unsigned manifest describing them.
//
// 走査対象から外れたファイル（.sha256 サイドカーや README）は黙って無視するが、
// **1件も見つからなければエラー**にする。空の一覧に署名すると「検証は通るが
// 何も配れない」マニフェストができ、原因が分かりにくい故障になる。
func BuildReleaseManifest(dir, version, notes string, now time.Time) (ReleaseManifest, error) {
	if err := ValidateReleaseVersion(version); err != nil {
		return ReleaseManifest{}, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ReleaseManifest{}, fmt.Errorf("配布ディレクトリを読めません: %w", err)
	}

	var arts []ReleaseArtifact
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		art, ok := ParseReleaseFilename(e.Name())
		if !ok {
			continue
		}
		full := filepath.Join(dir, e.Name())
		sum, size, err := hashFile(full)
		if err != nil {
			return ReleaseManifest{}, fmt.Errorf("%s: %w", e.Name(), err)
		}
		art.SHA256 = sum
		art.Bytes = size
		arts = append(arts, art)
	}
	if len(arts) == 0 {
		return ReleaseManifest{}, fmt.Errorf("%s に配布物が1件も見つかりません（命名規則を確認してください）", dir)
	}

	// 決定的な順序にする。同じ入力からは同じバイト列が出て、署名を作り直しても
	// 差分がファイル順で揺れない。
	sort.Slice(arts, func(i, j int) bool { return arts[i].Filename < arts[j].Filename })

	return ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Version:       strings.TrimSpace(version),
		CreatedAt:     now.UTC(),
		Notes:         notes,
		Artifacts:     arts,
	}, nil
}

// MarshalReleaseManifest renders the manifest to the exact bytes that get signed.
//
// 署名対象は書き出したファイルそのもの。読み直して整形し直すと署名が合わなくなる
// ので、生成と署名は必ずこの同じバイト列を見ること。
func MarshalReleaseManifest(m ReleaseManifest) ([]byte, error) {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func hashFile(path string) (sum string, size int64, err error) {
	// #nosec G304 -- path は走査したディレクトリ内のエントリ名を結合したもので、
	// 命名規則の正規表現を通ったものだけが来る（区切り文字を含み得ない）。
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	// 読み取り専用で開いたファイルの Close は失敗しても拾えることが無い。
	// errcheck を黙らせるためではなく、戻り値を見ないことを明示するために包む。
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
