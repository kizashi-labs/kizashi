package handlers

import "time"

// 事前集計（continuous aggregate）を読む問い合わせが共通で使う「窓の割り方」。
//
// ★**どの CAGG でも同じ形で割る。** 実体化のみ（`materialized_only=true`）が
// 既定なので、**未実体化の範囲は実値から読まないと静かに少ない数字になる**
// （2026-11-19 の実測で 0.2〜0.6%）。しかもバケットの境界は窓の先頭と揃わない
// ので、**先頭の端数も実値から読む**（レビュー #2021 の指摘）。
//
//	[窓の先頭, 最初の完全なバケット)   実値
//	[最初の完全なバケット, 透かし)     CAGG
//	[透かし, いま]                     実値
//
// ★**CAGG は加速器であって、正の出どころではない。** 使えない・古いときは
// `UseCAGG=false` で実値が窓を丸ごと見る —— 答えは変わらず遅くなるだけ。

// uebaCAGGPlan — 窓をどう割るか。
type uebaCAGGPlan struct {
	// UseCAGG が false なら、実値だけで窓を丸ごと読む。
	UseCAGG bool
	// WindowStart — 窓の先頭。**SQL の NOW() ではなく Go で 1 回決める**
	// （3 つの範囲が別々の時刻を見ると、境界がずれて二重計上か取りこぼしになる）。
	WindowStart time.Time
	// HeadEnd — CAGG に任せられる範囲の**始まり**。
	// `[WindowStart, HeadEnd)` は実値から読む。
	//
	// 最初の「完全な」1 時間バケットの開始か、**実体化されている最も古い
	// バケット**の、遅いほう。★後者を見ていなかったのが 2026-11-20 の穴
	// （下の uebaMakeCAGGPlan の注記）。
	HeadEnd time.Time
	// LiveFrom — 実体化済みの上端。`[LiveFrom, いま]` は実値から読む。
	LiveFrom time.Time
}

// uebaFirstCompleteBucket — 窓の先頭以降で最初に始まる 1 時間バケット。
//
// ★**migration 002 の `time_bucket('1 hour', time)` は UTC の時刻境界に揃う。**
// 窓が 14:35 始まりなら、14:00 のバケットは 14:00〜15:00 を含むので、
// **`bucket >= 14:35` で丸ごと落とすと 14:35〜15:00 のイベントが消える**
// （最大 1 時間ぶん。レビュー #2021 の指摘）。逆に丸ごと入れると
// 14:00〜14:35 を窓の外から数える。どちらも境界の取り違えなので、
// **端数は実値から読む。**
func uebaFirstCompleteBucket(windowStart time.Time) time.Time {
	truncated := windowStart.Truncate(time.Hour)
	if truncated.Equal(windowStart) {
		return windowStart
	}
	return truncated.Add(time.Hour)
}

// uebaMakeCAGGPlan — 透かしから、重なりのない 3 分割を決める。
//
//	caggUsable=false        → UseCAGG=false（実値だけ。表が無い・権限が無い）
//	透かしが無い（NULL）    → UseCAGG=false（実体化された範囲が無い）
//	透かし <= HeadEnd       → UseCAGG=false（CAGG の寄与が無いか、範囲が逆向き）
//	それ以外                → 3 分割
//
// ★**どの分岐でも答えは同じ。** 違うのは速さだけ。
// uebaCAGGMaxStaleness — 透かしがこれより古ければ、CAGG を使わない。
//
// ★**遅れて届いたイベントは、既に実体化されたバケットには入らない。**
// 端末が offline のあいだ溜めた分は、再接続時に**元の時刻で**書かれる
// （`agent/internal/transport/grpc_client.go` が吐き出し、ingestion が
// `evt.GetTimestamp()` を保つ）。その時刻のバケットが既に実体化されていると、
// **次の refresh まで CAGG からは見えない。**
//
// プロセス走査ではこれが効く: 遅れて届いた画像が**「1 台だけで見られた希少
// プロセス」として出る**（2 台目の観測が遅れただけなのに）。件数が少しずれる
// ネットワーク件数より重い（レビュー #2022 の指摘）。
//
// ★**更新が動いているあいだは、ずれは次の refresh（最大 1 時間）で消える。**
// この repo の CAGG は `schedule_interval => 1 hour` で、#557 は
// `start_offset => 31 days` なので、**窓の中の無効化されたバケットは作り直される**
// （既存の events_hourly は 3 日なので、それより古い分は直らない）。
//
// ★**問題は「更新が止まったとき」。** そのとき透かしは進まないが、CAGG は
// 古い中身を返し続けるので、**遅れて届いた分が永久に見えない。**
// 「CAGG は加速器で、止まれば遅くなるだけ」は**未実体化の範囲にしか
// 当てはまらなかった。**
//
// so 透かしが古すぎれば CAGG を使わない。**「永久に見えない」を「上限の時間で
// 実値に戻る」に変える。**
//
// ★**上限は 6 時間。構造から導く。**（2026-11-20 に 3 時間で事故った）
//
// 最初は 3 時間にしていた。根拠は「`end_offset 1h ＋ schedule 1h` で普通に
// 生じる遅れは最大 2 時間、余裕 1 時間」だった。**1 バケットぶん足りなかった。**
//
// 実行時刻 T では `T - end_offset` より**前に完全に収まる**バケットだけが
// 実体化される。バケットは 1 時間幅なので:
//
//	10:48 の実行 → 09:48 より前に完全に収まる → **08:00 まで**
//	次の実行は 11:48 なので、それまで透かしは 08:00 のまま
//	11:17 に測ると **遅れ 3 時間 17 分**（実測）
//
// つまり構造上の最大は `schedule(1h) + end_offset(1h) + bucket(1h) = 3 時間`
// **を超える**。3 時間ちょうどは**必ずときどき超える値**だった。
//
// **実測 (2026-11-20、検証 EC2)**: 更新ジョブは正常（成功 5754 / 9、失敗 0）
// なのに透かしが 3h17m 遅れ、**意図した崖に落ちて 30 日窓が 7m12s に戻った**
// （プロセス 3m18s ＋ エンティティ 3m13s —— どちらも事前集計を使わない値）。
// 答えは正しいまま遅くなっただけだが、**閾値が実測に合っていなかった。**
//
// so 下限 3 時間の 2 倍を取る。#2018 で「余裕 1.6 倍は薄い」と指摘された
// のと同じ理由で、1 倍ちょうどに置かない。
//
// ★**これは意図した崖である。** 更新が遅れると 30 日窓は 2〜3 分に戻る。
// 「速いが静かに違う数字」より「遅いが正しい」を採る —— 遅くなったことは
// スロークエリのログに出るが、静かに違う数字は誰にも出ない。
//
// ★**残る穴**: 更新が動いていても、遅れて届いた分は**次の refresh まで
// （最大 1 時間）見えない**。`events_raw` に取り込み時刻の列が無いので、
// 「古い時刻で最近届いた行」を見分ける方法がデータ上に無い（2026-11-20 に
// 列を確認: time / agent_id / event_id / event_type / severity /
// anomaly_score / raw_data / rule_matches / alert_id / tenant_id）。
// 事前集計をやめる以外の手が無いので、**穴として書いておく。**
const uebaCAGGMaxStaleness = 6 * time.Hour

// uebaMakeCAGGPlan — 透かし（新しい端）と**古い端**から、重なりのない 3 分割を決める。
//
// ★**古い端を見ないと、静かに少ない数字になる。**（2026-11-20、検証 EC2 で実測）
//
// migration 557 で CAGG を `WITH NO DATA` で作った直後、初回の実体化は
// **新しい側から**進む。15 分後の状態:
//
//	窓の先頭        2026-10-21 02:34
//	実体化の古い端  2026-11-05 09:00
//	穴              **15 days 06:25（窓の 51%）**
//
// 透かし（`max(bucket) + 1 時間`）は 11-20 01:00 で、鮮度の判定も通る。
// **それでも `[窓の先頭, 透かし)` を CAGG に任せると、10-21 〜 11-05 が
// どちらの枝にも入らない。** 透かしは実体化の**新しい端**しか表さない。
//
// so CAGG に任せる範囲の始まりは、**最初の完全なバケットと古い端の、遅いほう**。
// 残りは実値が読む（＝埋まるまでは今までと同じ速さで、答えは正しい）。
func uebaMakeCAGGPlan(watermark, oldest *time.Time, caggUsable bool, now, windowStart time.Time) uebaCAGGPlan {
	p := uebaCAGGPlan{
		WindowStart: windowStart,
		HeadEnd:     uebaFirstCompleteBucket(windowStart),
	}
	if !caggUsable || watermark == nil {
		return p
	}
	// ★実体化の古い端が窓の中にあるなら、そこまでは実値から読む。
	// oldest が nil（1 行も実体化されていない）なら CAGG は使えない。
	if oldest == nil {
		return p
	}
	if oldest.After(p.HeadEnd) {
		p.HeadEnd = *oldest
	}
	if !watermark.After(p.HeadEnd) {
		// 実体化が窓より古い（更新が長く止まっている）か、使える範囲が無い。
		return p
	}
	if now.Sub(*watermark) > uebaCAGGMaxStaleness {
		// 更新が止まっている。**古い中身を返し続けると、遅れて届いた分が
		// 永久に見えない**（希少プロセスの誤判定になる）。実値へ落ちる。
		return p
	}
	p.UseCAGG = true
	p.LiveFrom = *watermark
	return p
}
