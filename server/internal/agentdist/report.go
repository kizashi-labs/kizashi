package agentdist

import (
	"log/slog"
	"sort"
)

// NotDeliverableMsg は「端末が更新を受け取れない」ことを告げるログの見出しです。
//
// **起動時と定期観測で同じ文言にします** (#1246)。以前は起動時が
// 「エージェントは更新を受け取れません…」、Watch が「エージェントが更新を
// 受け取れなくなりました」で、運用手順の grep
// （docs/ops/Windowsインストーラ系統の棚卸し.md）は前者しか拾えませんでした。
const NotDeliverableMsg = "エージェントは更新を受け取れません（署名済みリリースマニフェストが揃っていません）"

// SeedBrokeDeliveryMsg は、この起動での展開 (Seed) が署名との食い違いを
// 生んだときの見出しです。NotDeliverableMsg と同じ語を含めて、同じ grep で拾えます。
const SeedBrokeDeliveryMsg = "エージェントは更新を受け取れません: この起動での配布物の展開が署名済みマニフェストとの食い違いを生みました。再署名するまで全端末の更新は止まります"

// BrokenBySeed は、食い違っている配布物のうち、この起動で Seed が
// 書き換えたものを返します（名前順）。
//
// 重ならないなら、食い違いは展開の前からあった（誰かが手で置いた、署名が
// 古いまま、など）ので、展開のせいにはしません。
//
// **配れない主因が展開で生じ得ないものなら、重なっても名指ししません。**
// CheckManifest は署名が無くても・無効でも照合を最後までやり、Mismatched を
// 埋めます。ここで絞らないと「release.json.sig がありません」と同じ行で
// 「この起動での配布物の展開が食い違いを生みました」と ERROR で言い、展開の
// 前から配れなかったものを展開のせいにします（#1247 のレビューで実測）。
// 展開が生めるのは中身の食い違いと、新しいイメージが刻んだ版と前の
// マニフェストの版の食い違いだけです（イメージを入れ替えると両方が同時に起き、
// 原因の順位では版の方が先に出ます）。
//
// 版の食い違いは展開の前からあり得ます（AGENT_LATEST_VERSION を上げて
// 再署名していないところへ、後のデプロイが中身も書き換えた）。そのときも
// 名指ししますが、やることは同じ再署名なので、区別のために状態を持ち
// 越すことはしません。
func BrokenBySeed(st ManifestState, written []string) []string {
	if len(st.Mismatched) == 0 || len(written) == 0 {
		return nil
	}
	if c := st.Cause(); c != FaultArtifactsMismatched && c != FaultVersionMismatch {
		return nil
	}
	w := make(map[string]bool, len(written))
	for _, n := range written {
		w[n] = true
	}
	var out []string
	for _, n := range st.Mismatched {
		if w[n] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// ReportDeliverability は配れない状態をログに出します。written は、この起動で
// Seed が書き換えたファイルです（定期観測からは nil）。
//
//   - 食い違いが展開と重なる → ERROR で因果を名指しする。「展開しました」
//     （INFO）と「一致しません」（WARN）が隣り合うだけでは、前者が後者を
//     生んだとは読めない。やることは再署名だけだと書く
//   - それ以外 → WARN（従来どおり、原因は Reason が言う）
//
// 配れる状態ではなにも出しません（出すかどうかは呼び出し側が決めます）。
func ReportDeliverability(st ManifestState, binDir string, written []string) {
	if st.Deliverable() {
		return
	}
	attrs := []any{
		"reason", st.Reason(), "dir", binDir,
		"advertised", st.Advertised, "manifest_version", st.ManifestVersion,
		"hint", "docs/ops/リリース署名手順.md",
	}
	if broken := BrokenBySeed(st, written); len(broken) > 0 {
		slog.Error(SeedBrokeDeliveryMsg, append([]any{"rewritten_by_seed", broken}, attrs...)...)
		return
	}
	slog.Warn(NotDeliverableMsg, attrs...)
}
