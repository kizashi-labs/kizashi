package agentdist

import (
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// 変種を名乗る配布物が、**本当にその変種の中身を持っているか**を見ます。
//
// ## なぜ要るのか
//
// 実測 (2026-10-28): 検証 EC2 は `edr-agent-linux-amd64-ebpf` を 2 か月
// 配り続けていましたが、中身は `-tags=ebpf`（観測のみ）で、同じディレクトリの
// `edr-agent-linux-amd64` と**バイト単位で同一**でした。LSM 強制版
// （`-tags "ebpf prevention"`）は一度も載っていません。
//
// **どの検査も異常を出しませんでした。** CheckManifest は「実体・サイドカー・
// 一覧・署名が互いに整合しているか」を見ます —— 整合していました
// （`deliverable` は 1、`fault{*}` は全 0、署名も有効）。**中身がどのタグで
// 建てられたかは、誰も見ていませんでした。**
//
// 隣の仕組みも黙ります。`keepsDestination` は配布中が**強い**（防御が入って
// いる）ときだけ判断するので、弱ければ守る・譲るのどちらの分岐にも入りません
// （preserve.go）。`warnUnlistedPreserved` は**守った名前が一覧に無い**ときの
// 警告なので、守る対象そのものが無い場合は鳴りません。
//
// だから、名前が変種を名乗るなら、**中身がそれを裏づけているか**を測ります。
// 経路と証拠は docs/ops/LSM強制版が配布に載らない経路.md。
//
// ## これは配布を止めません
//
// 判定は `Deliverable()` に**効きません**（`Staged` と同じ扱い）。強制版が
// 載っていないことを「配れない」にすると、**全端末の自動更新が止まります** ——
// 観測のみの agent が配られている方がまだ軽いので、直し方を指し示すだけに
// します。この分離は TestAWeakVariantDoesNotStopDelivery が留めます。
//
// ## ビルド時の検査との関係
//
// `agent-windows-prevention.yml` は焼いた直後に「防御版になっていません」で
// 落とします（同じ考えの、作る側の検査）。ここはその**配る側**です ——
// 焼けたものが実際に配布ディレクトリに載っているかは、別の経路が決めるので
// （イメージが同じ名前へ複製する、人が置き忘れる）、両方要ります。

// requiredVariantTag は、その変種を名乗る配布物が持っていなければならない
// build タグです。
//
// ★**`-ebpf` に求めるのは `ebpf` ではなく `prevention` です。** イメージも
// `-tags=ebpf` を建てて同じ名前へ複製するので（server/Dockerfile の `cp`）、
// `ebpf` が在ることは何も証明しません。2 つを区別できるのは `prevention`
// だけで、`preserve.go` の `enforcing` も同じ語で判断しています。
//
// 出どころはワークフローの `go build`（実測 2026-10-28）:
//
//	-ebpf        agent-ebpf.yml                -tags "ebpf prevention"
//	-prevention  agent-windows-prevention.yml  -tags prevention
//	-esf         agent-macos-esf.yml           -tags esf
//
// **表に無い接尾辞については何も主張しません。** 新しい変種を配り始めたら
// TestEveryShippedVariantHasARequiredTag が落ちるので、そこで決めてください。
var requiredVariantTag = map[string]string{
	"ebpf":       "prevention",
	"prevention": "prevention",
	"esf":        "esf",
}

// 変種の状態。**指標のラベルに載せるので、値は有限で固定**です。
const (
	// VariantOK: 置かれている実体すべてが、求めるタグを持っている。
	VariantOK = "ok"
	// VariantWeak: 置かれているのに、求めるタグが無い。**名前だけが変種。**
	VariantWeak = "weak"
	// VariantUnreadable: 置かれているが buildinfo が読めない（Go のバイナリで
	// ない、壊れている）。弱いと**断定はできません**。
	VariantUnreadable = "unreadable"
	// VariantAbsent: その変種の実体が置かれていない。
	//
	// **これは異常ではありません。** 一覧に無いものは端末も要求できないので、
	// 「配っていない」だけです（macOS ESF 版を配らない構成は普通にあります）。
	// 系列を出すのは、**置かれていた変種が消えたときに weak の 1 が残らない
	// ようにする**ためです。
	VariantAbsent = "absent"
)

// AllVariantStates は指標に出す状態の全部です。**毎回すべてを書き出します** ——
// 該当するものを 1、残りを 0 に。書かないと、状態が変わったときに前の系列が
// 1 のまま残り、**直したはずの警報が鳴り続けます**（AllFaultCauses と同じ理由）。
var AllVariantStates = []string{VariantOK, VariantWeak, VariantUnreadable, VariantAbsent}

// AllVariants は requiredVariantTag の変種を名前順に返します。**指標は毎周期
// この全部を書きます**（系列を増やさないため、表の外の語は出しません）。
func AllVariants() []string {
	out := make([]string, 0, len(requiredVariantTag))
	for v := range requiredVariantTag {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// VariantContent は、1 つの変種について観測した結果です。
type VariantContent struct {
	Variant string
	// State は AllVariantStates のどれかです。実体が複数あるとき（darwin の
	// amd64 / arm64 など）は**重い方**を採ります: weak > unreadable > ok > absent。
	// 1 つでも名前負けしていれば、その変種を要求する端末が居る以上 weak です。
	State string
	// Files は観測した実体の名前です（absent では空）。
	Files []string
	// Offenders は、求めるタグが無かった／読めなかった実体です。
	Offenders []string
	// GotTags は Offenders の 1 つ目から読めたタグです（運用者がログで
	// 「では何が配られているのか」を読めるように）。読めなければ空。
	GotTags string
}

// WantTag は、この変種が持っていなければならない build タグです。
func (v VariantContent) WantTag() string { return requiredVariantTag[v.Variant] }

// variantSeverity は「重い方を採る」ための順位です。
//
// weak を unreadable より重く置くのは、weak が**断定**（タグが読めて、無い）
// なのに対し、unreadable は分からないからです。分からないものを最悪として
// 扱うと、Go 以外の配布物を 1 つ足すたびに警報が鳴ります。
func variantSeverity(state string) int {
	switch state {
	case VariantWeak:
		return 3
	case VariantUnreadable:
		return 2
	case VariantOK:
		return 1
	default: // VariantAbsent
		return 0
	}
}

// variantSidecarSuffixes は配布物の添えものです。**実体ではないので見ません。**
var variantSidecarSuffixes = []string{".sha256", ".sig", ".json", ".txt", ".md"}

// variantOf は、この名前が名乗っている変種を返します。
//
// 最後の `-` より後ろだけを見ます。`edr-agent-linux-amd64` は `amd64` で
// 表に無いので false、`edr-agent-windows-amd64-prevention.exe` は `.exe` を
// 外して `prevention` です。
func variantOf(name string) (string, bool) {
	for _, s := range variantSidecarSuffixes {
		if strings.HasSuffix(name, s) {
			return "", false
		}
	}
	base := strings.TrimSuffix(name, ".exe")
	i := strings.LastIndex(base, "-")
	if i < 0 {
		return "", false
	}
	v := base[i+1:]
	if _, ok := requiredVariantTag[v]; !ok {
		return "", false
	}
	return v, true
}

// CheckVariants は配布ディレクトリを読み、変種ごとの状態を名前順に返します。
//
// **error を返しません。** ディレクトリが読めなければ、どの変種も「置かれて
// いない」と答えます —— 配れるかどうかは CheckManifest の ReadError が運ぶ
// ので、ここで同じ失敗を二重に報告しても、呼び出し側に別の判断はありません
// （keepsDestination と同じ考え）。
func CheckVariants(binDir string) []VariantContent {
	byVariant := map[string]*VariantContent{}
	for _, v := range AllVariants() {
		byVariant[v] = &VariantContent{Variant: v, State: VariantAbsent}
	}

	entries, err := os.ReadDir(binDir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			v, ok := variantOf(name)
			if !ok {
				continue
			}
			vc := byVariant[v]
			vc.Files = append(vc.Files, name)

			state := VariantOK
			gotTags := ""
			f, readOK := readBuild(filepath.Join(binDir, name))
			switch {
			case !readOK:
				state = VariantUnreadable
			case !buildHasTag(f, requiredVariantTag[v]):
				state = VariantWeak
				gotTags = f.tags
			}
			if state != VariantOK {
				vc.Offenders = append(vc.Offenders, name)
				if vc.GotTags == "" {
					vc.GotTags = gotTags
				}
			}
			if variantSeverity(state) > variantSeverity(vc.State) {
				vc.State = state
			}
		}
	}

	out := make([]VariantContent, 0, len(byVariant))
	for _, v := range AllVariants() {
		out = append(out, *byVariant[v])
	}
	return out
}

// buildHasTag は、焼いたときの build タグにこの語が在るかを返します。
// `readBuild` が読んだ `-tags=a,b,c` を分解します。
func buildHasTag(f buildFacts, tag string) bool {
	for _, t := range strings.Split(f.tags, ",") {
		if strings.TrimSpace(t) == tag {
			return true
		}
	}
	return false
}

// VariantContentMsg は、名前だけが変種になっているときのログの見出しです。
//
// **文言を定数にするのは grep のためです**（NotDeliverableMsg と同じ理由）。
// 起動時と定期観測で同じ語を出さないと、運用手順の grep が片方しか拾いません。
const VariantContentMsg = "変種を名乗る配布物が、その変種の中身を持っていません（名前は変種、配っているのは別の build）"

// VariantUnreadableMsg は、変種の実体の buildinfo が読めないときの見出しです。
const VariantUnreadableMsg = "変種を名乗る配布物の buildinfo が読めません（その変種の中身かどうかを確かめられません）"

// ReportVariants は、名前負けしている変種をログに出します。
// ok と absent では何も出しません（absent は異常ではありません）。
func ReportVariants(variants []VariantContent, binDir string) {
	for _, vc := range variants {
		switch vc.State {
		case VariantWeak:
			slog.Warn(VariantContentMsg,
				"variant", vc.Variant, "files", vc.Offenders,
				"want_tag", vc.WantTag(), "got_tags", vc.GotTags,
				"dir", binDir, "hint", "docs/ops/LSM強制版が配布に載らない経路.md")
		case VariantUnreadable:
			slog.Warn(VariantUnreadableMsg,
				"variant", vc.Variant, "files", vc.Offenders,
				"want_tag", vc.WantTag(),
				"dir", binDir, "hint", "docs/ops/LSM強制版が配布に載らない経路.md")
		}
	}
}

// VariantRecoveredMsg は、名前負けが直ったときの見出しです。**直った瞬間も
// 残します** —— 変わったときだけ書く仕組みで片方しか書かないと、運用者は
// 直った時刻を読み違えます（2026-09-16 に偽の復旧だけが残った件と同じ形）。
const VariantRecoveredMsg = "変種を名乗る配布物が、その変種の中身になりました"

// VariantVanishedMsg は、配っていた変種の実体が無くなったときの見出しです。
const VariantVanishedMsg = "配っていた変種の配布物が無くなりました（この変種を要求する端末は受け取れません）"

// reportVariantChanges は、状態が変わった変種だけをログに出します。
func reportVariantChanges(changed []VariantContent, binDir string) {
	for _, vc := range changed {
		switch vc.State {
		case VariantOK:
			slog.Info(VariantRecoveredMsg,
				"variant", vc.Variant, "files", vc.Files, "tag", vc.WantTag())
		case VariantAbsent:
			slog.Warn(VariantVanishedMsg, "variant", vc.Variant, "dir", binDir)
		default:
			ReportVariants([]VariantContent{vc}, binDir)
		}
	}
}

// variantStates は、変種 → 状態の対応を返します（遷移の比較用）。
func variantStates(variants []VariantContent) map[string]string {
	out := make(map[string]string, len(variants))
	for _, vc := range variants {
		out[vc.Variant] = vc.State
	}
	return out
}

// variantWatch は、変種の状態が**変わった**ことを見ます。
//
// 5 分ごとに同じ WARN を出すと、本当に変わった瞬間がログの中に埋もれます
// （contentWatch / Watch の `last` と同じ考え）。指標の方は毎周期書きます。
type variantWatch struct {
	last map[string]string
}

// changed は、前回と状態が違う変種だけを返します。初回は、ok と absent 以外を
// 返します（**起動した時点で既に名前負けしている**のが普通の入り方なので、
// 「変わっていないから黙る」にすると永久に出ません）。
func (w *variantWatch) changed(variants []VariantContent) []VariantContent {
	now := variantStates(variants)
	var out []VariantContent
	for _, vc := range variants {
		prev, seen := w.last[vc.Variant]
		switch {
		case !seen:
			if vc.State != VariantOK && vc.State != VariantAbsent {
				out = append(out, vc)
			}
		case prev != vc.State:
			out = append(out, vc)
		}
	}
	w.last = now
	return out
}
