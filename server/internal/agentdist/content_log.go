package agentdist

import (
	"context"
	"log/slog"
	"sort"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/tick"
)

// ContentSink は、配布物の入れ替わりを残す先です。
//
// **プリミティブだけで受けます。** ここに agentdist の型を出すと、実装する側
// (store) がこのパッケージを import することになり、層が逆向きになります。
type ContentSink interface {
	// LastDigests は、最後に記録した値を ファイル名 → sha256(hex) で返します。
	// 記録が無いファイルは含まれません。
	LastDigests(ctx context.Context) (map[string]string, error)
	// RecordChange は 1 件の遷移を残します。from が空なら「記録が無い」です。
	RecordChange(ctx context.Context, file, from, to string) error
}

// Change は配布ディレクトリで観測された 1 件の入れ替わりです。
type Change struct {
	File string
	// From は直前に記録されていた値。空なら記録が無い（初回観測）。
	From string
	// To は今回観測した値。空ならファイルが無くなった。
	To string
}

// FirstSeen は「記録が無いところに現れた」かどうかです。**遷移ではありません。**
func (c Change) FirstSeen() bool { return c.From == "" }

// Removed は、記録されていたファイルが無くなったかどうかです。
func (c Change) Removed() bool { return c.To == "" }

// ContentTracker は、配布ディレクトリの中身が入れ替わったことを覚えて記録します。
//
// ## なぜ要るのか
//
// `CheckManifest` は「実体・サイドカー・release.json・署名が互いに整合している
// か」を見ます。**整合していれば何も言いません。** 2026-09-24、配布物 1 件が
// 差し替えられ、サイドカーと release.json も一緒に更新されました。版は据え置き
// です。既存の監視はすべて整合と読み、`deliverable` は 1 のままでした ——
// **正しい判定です。** 差し替え自体は正規の操作でもあります（版据え置きの配信、
// #1229）。
//
// 欠けていたのは判定ではなく**記憶**です。誰が置いたかを突き止めるのに 2 日
// かかり、決め手は結局「その時間帯のコミットを UTC で数える」ことでした。
// **時間窓さえ分かっていれば数分で済みました。**
//
// ## これは警報ではありません
//
// 正規の差し替えと不正な差し替えは、このディレクトリを見るかぎり外形が同じ
// です。ここが作るのは**記録**で、短くなるのは帰属にかかる時間です。防止では
// ありません。防ぐなら書き込み口を絞る話になります（案 B、未着手）。
//
// ## 再起動をまたぐ
//
// 直前の値は `ContentSink` から読み直します。api の再起動で覚えていた集合を
// 失うと、**止まっている間の差し替えが記録から消えます** —— この環境では
// デプロイのたびに再起動するので、現実に起きます。
type ContentTracker struct {
	sink ContentSink
	prev map[string]string
	// loaded は、sink からの読み直しを試したかどうかです。**成否ではありません** ——
	// 読めなかったときに毎周期問い合わせ直すと、DB が落ちている間に記録が
	// 溢れます。
	loaded bool
}

// NewContentTracker は sink に記録するトラッカーを作ります。sink が nil なら
// 記録しません（DB を持たない構成のため。ログと指標は出ます）。
func NewContentTracker(sink ContentSink) *ContentTracker {
	return &ContentTracker{sink: sink}
}

// ApplyState は、CheckManifest の結果を Apply に渡します。**配布物を数え切れて
// いない周期は比べません**（直前の記録も動かしません）。
//
// release.json が無い・読めない・壊れている周期の ContentHashes には配布物が
// 入っていません。そのまま Apply すると、全件を「消失」と記録して基準を捨て、次の
// 周期に全件が「初回観測」になります。**その間に本物の差し替えがあっても、
// 遷移として残らず、edr_agent_manifest_content_changed_total も動きません。**
// 壊れている間のことは edr_agent_manifest_fault が言うので、ここでは黙ります。
func (t *ContentTracker) ApplyState(ctx context.Context, st ManifestState) []Change {
	if !st.ContentHashesComplete {
		return nil
	}
	now := copyDigests(st.ContentHashes)
	// 版も 1 件の「ファイル」として同じ記録に残す（ManifestVersionKey）。
	// **再起動をまたいで前回の版を知るため**です —— 正規の配布は配布物を
	// 差し替えてから api を再起動するので、メモリだけでは版が変わったことが
	// 分からない。
	if st.ManifestVersion != "" && st.SignatureValid {
		now[ManifestVersionKey] = st.ManifestVersion
	}
	return t.Apply(ctx, now)
}

// ManifestVersionKey は、配布中の署名済みの版を記録するときの名前です。
// 実在のファイル名と衝突しないよう `@` で始めます。
//
// ★**版が変わった周期の入れ替わりは、警報の指標に数えません。**
// edr_agent_manifest_content_changed_total（EDRAgentArtifactsSwappedInPlace、
// critical）は「版を据え置いたまま中身が入れ替わった」を鳴らすためのもの。
// 以前はここで版を見ずに数えていたので、**正規のリリースのたびに 14 本ぶん
// 数えて critical が鳴った**（実測 2026-11-09、1.4.39 → 1.4.40 の配布直後）。
// 記録とログには今までどおり残す（誰がいつ置いたかを辿るため）。
const ManifestVersionKey = "@manifest_version"

// Apply は、いま観測した値を直前の記録と比べ、変化をすべて残します。
//
// **報告先はここ 1 か所に寄せます。** ログ・指標・監査ログを呼び出し側で
// 別々に書くと、片方だけ足した修正が通ってしまいます。
func (t *ContentTracker) Apply(ctx context.Context, now map[string]string) []Change {
	if !t.loaded {
		t.loaded = true
		if t.sink != nil {
			last, err := t.sink.LastDigests(ctx)
			if err != nil {
				// **読めなかったことを「記録が無い」と混ぜません。** 混ぜると、
				// DB が読めないだけで全件が「初回観測」として残ります。
				slog.Warn("配布物の前回値を読めませんでした。この周期は基準の取得だけにします",
					"error", err)
				t.prev = copyDigests(now)
				return nil
			}
			t.prev = last
		}
	}

	prevVer, nowVer := t.prev[ManifestVersionKey], now[ManifestVersionKey]
	versionChanged := prevVer != "" && nowVer != "" && prevVer != nowVer
	changes := diffDigests(t.prev, now)
	t.prev = copyDigests(now)
	if len(changes) == 0 {
		return nil
	}

	for _, c := range changes {
		switch {
		case c.File == ManifestVersionKey && c.FirstSeen():
			// 初めて記録した（この仕組みを入れた直後）。版が変わったのではない。
			slog.Info("配布中の版を記録しました", "version", c.To)
		case c.File == ManifestVersionKey:
			slog.Info("配布中の版が変わりました", "from", c.From, "to", c.To)
		case c.FirstSeen():
			// 初回観測は遷移ではないので、指標は動かしません。
			slog.Info("配布物の値を記録しました（前回値の記録がありません）",
				"file", c.File, "sha256", c.To)
		case versionChanged:
			// 版の更新に伴う入れ替え（正規のリリース）。数えない。
			slog.Info("版の更新に伴って配布物が入れ替わりました",
				"file", c.File, "from", c.From, "to", c.To,
				"version_from", prevVer, "version_to", nowVer)
		case c.Removed():
			metrics.AgentManifestContentChanged.Inc()
			slog.Warn("配布物が無くなりました",
				"file", c.File, "was", c.From)
		default:
			metrics.AgentManifestContentChanged.Inc()
			// **版を出しません。** 版が同じまま中身だけ変わるのがこの記録の
			// 主目的なので、版を添えると「変わっていない」と読めてしまいます。
			slog.Warn("配布物の中身が入れ替わりました",
				"file", c.File, "from", c.From, "to", c.To)
		}
		if t.sink == nil {
			continue
		}
		if err := t.sink.RecordChange(ctx, c.File, c.From, c.To); err != nil {
			// ★**slog.Error では足りません。** この仕組みの目的は「後から
			// 辿れること」なので、記録が残らないまま回り続けるのは
			// **外から見えるべき失敗**です。ログだけだと「周期は回っている
			// のに何も残っていない」が誰にも見えません。
			tick.Fail(ctx, err, "配布物の入れ替わりを記録できませんでした",
				"file", c.File)
		}
	}
	return changes
}

// diffDigests は prev → now の変化を、ファイル名順で返します。
func diffDigests(prev, now map[string]string) []Change {
	var out []Change
	for f, to := range now {
		if from := prev[f]; from != to {
			out = append(out, Change{File: f, From: from, To: to})
		}
	}
	for f, from := range prev {
		if _, ok := now[f]; !ok {
			out = append(out, Change{File: f, From: from})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out
}

func copyDigests(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
