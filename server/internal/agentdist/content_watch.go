package agentdist

import (
	"log/slog"
	"sort"

	"github.com/edr-platform/server/internal/metrics"
)

// contentWatch は、版が同じまま配布物の実体が入れ替わったことを見つけます。
//
// **比較は Watch の中でだけ持ちます** —— Observe は単発でも呼ばれるので、
// そこに前回との比較を持たせると、呼び方によって鳴ったり鳴らなかったりします。
//
// ★**数えるのは「前回も今回もあって、ハッシュが違うファイル」だけです。**
// 1 本の指紋に束ねていたときは、ディスクに既にあったファイルを同じ版のまま
// 一覧へ足すだけで「変わった」になりました（VERSION を据え置いて `-ebpf` 版を
// 焼き足したイメージへ api を入れ替え、手順どおり一覧を作り直すと起きる形）。
type contentWatch struct {
	version string
	// hashes は、この版で**一度でも観測した**各ファイルのハッシュです。
	// 今回見えなかったファイルも消しません —— 1 周だけ一覧から外して
	// 次の周に別物で戻す、という形を素通りさせないためです。
	hashes map[string]string
}

// swappedFile は入れ替わった 1 件です。Before / After はディスク上の sha256。
type swappedFile struct {
	Name, Before, After string
}

// observe は今回の観測を取り込み、入れ替わったファイルを返します（名前の昇順）。
//
//   - 版が変わったら、それは普通の配備です。覚え直すだけで鳴らしません。
//   - 今回の実体が 1 件も読めないとき（マニフェストが無い・壊れている等）は
//     **何も更新しません。** 「読めなかった」を「中身が変わった」と言わず、
//     かつ A → 読めない → B と進んだときに A と B を比べられるようにするためです。
func (w *contentWatch) observe(now ManifestState) []swappedFile {
	if len(now.ContentHashes) == 0 {
		return nil
	}
	if w.hashes == nil || now.ManifestVersion != w.version {
		w.version = now.ManifestVersion
		w.hashes = make(map[string]string, len(now.ContentHashes))
		for name, h := range now.ContentHashes {
			w.hashes[name] = h
		}
		return nil
	}
	var swapped []swappedFile
	for name, h := range now.ContentHashes {
		if old, ok := w.hashes[name]; ok && old != h {
			swapped = append(swapped, swappedFile{Name: name, Before: old, After: h})
		}
		w.hashes[name] = h
	}
	sort.Slice(swapped, func(i, j int) bool { return swapped[i].Name < swapped[j].Name })
	return swapped
}

// reportSwapped は入れ替わりを指標とログに出します。
//
// ★**版が同じまま中身が入れ替わった。** マニフェストも一緒に作り直されると、
// 実体とマニフェストは一致し、署名も有効で、deliverable は 1 のままです。
// **既存の検査は全部健全と答えます**（2026-09-24 の実例）。
//
// 実機確認手順の `-buildid` 手順（同版の別実体を置く）でも鳴ります。
// それは正しい挙動です —— 配備を伴わない差し替えであることに変わりはなく、
// 作業者を確かめて閉じます（docs/ops/監視ランブック.md）。
//
// 数えるのは**観測 1 周につき 1 回**です（何件入れ替わったかはログに出ます）。
func reportSwapped(binDir, version string, files []swappedFile) {
	if len(files) == 0 {
		return
	}
	metrics.AgentManifestContentChanged.Inc()
	for _, f := range files {
		slog.Warn("配布物の中身が入れ替わりました（版は据え置き）",
			"version", version, "file", f.Name,
			"before", short(f.Before), "after", short(f.After), "dir", binDir,
			"hint", "配備を伴わない差し替えです。誰が置いたかを確かめてください")
	}
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}
