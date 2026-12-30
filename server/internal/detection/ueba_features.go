// Package detection — UEBA 特徴量の抽出層。
//
// ここは「イベントを、利用者ごとの振る舞いのサンプルに変換する」責務だけを持つ。
// 判定そのもの (z-score / 希少性) は各特徴量の型が持ち、永続化は
// alert_pipeline.go の saveUEBAAnomaly が担う。
//
// ─── なぜ分けたか ────────────────────────────────────────────
//
// 元の実装は checkUEBAAnomaly の中で「イベント1件 = サンプル1件」を
// StatAnomalyDetector (Welford + z-score) に直接流していた。これが二種類の
// 壊れ方を同時に起こしていた。
//
//  1. 時刻 (exec_hour / login_hour) は周期量なので z-score が成立しない。
//     23時と0時の距離が23として計算され、折り返しのたびに大きな z が出る。
//     さらにサンプルがイベント件数に比例するため、cron 中心の端末は標準偏差が
//     ほぼ0に潰れ、別の時刻が1回来ただけで z=253 のような値になる。
//     検証環境では4週間で 590,523 行、うち critical が 90,953 行だった。
//
//  2. 「◯◯_count」系は常に定数 1 を渡していた。定数を Welford に入れると
//     mean=1 / stddev=0 になり、CheckAnomaly の分岐はどちらも成立しないので
//     z は恒久的に 0 になる。**名前に反してカウントではなく定数**であり、
//     どれだけイベントが流れても構造上1件も異常にならない。実測でも
//     process_exec_count は exec_hour と同じ 533,452 回サンプルされながら
//     0 行だった。
//
// 対応として、時刻は希少性 (hourProfile)、カウントは時間窓集計 (countWindow)
// に分けた。どちらもサンプルの単位がイベント件数から切り離されている。
package detection

import (
	"log/slog"
	"sync"
	"time"
)

// ─── 共通 ────────────────────────────────────────────────────

// UEBASampledFields は checkUEBAAnomaly が「存在するか」を見るイベント
// フィールド名の一覧。
//
// ★ **この一覧は飾りではなく検査の対象。** ingestion 側の
// TestUEBASampledFieldsAreProducedByIngestion が、ここに並ぶ名前が
// normalizeEventData の出力に実在することを確かめ、detection 側の
// TestUEBASampledFieldsMatchSource が、checkUEBAAnomaly のソースに現れる
// event["..."] と一致することを確かめる。両方あって初めて
// 「見ているキーが実際に生えている」ことが保証される。
//
// この検査が無かった間、checkUEBAAnomaly は "imagePath" / "file_path" /
// "bytes" という**どのイベントにも存在しないキー**を3つ見ており、
// 対応するメトリクスは4週間で1件も保存されなかった。コンパイルは通り、
// ログも出ず、単に静かに何も起きない類の壊れ方だった。
var UEBASampledFields = []string{
	"action",
	"bytes_recv",
	"bytes_sent",
	"image_path",
	"logon_type",
	"path",
	"process_name",
	"query",
	"user",
	"username",
}

// uebaMaxKeys は特徴量マップに保持する (利用者×メトリクス) の上限。
//
// 利用者名はテレメトリ由来 (root / uid:70 / NT AUTHORITY\SYSTEM など) で、
// 通常は端末あたり数十種類しかない。ただし「利用者名」を名乗る値が事実上
// 一意になる経路 (uid:<数値> が大量に出る、など) が将来生えたときに、
// このマップだけが静かに無制限に伸びるのは避けたい。上限に当たったら
// 新しいキーの学習をやめ、一度だけ警告する——黙って伸び続けるよりも、
// 「学習していない利用者がいる」ことが分かる方がよい。
const uebaMaxKeys = 10000

// ─── 時刻特徴量: 24ビンの希少性 ──────────────────────────────

const (
	// uebaHourMinLearningDays は判定を始めるのに必要な観測日数。
	// これ未満の間は一切判定しない (学習期間)。
	uebaHourMinLearningDays = 7
	// uebaHourCriticalDays は「一度も無い時間帯」を critical に上げる観測日数。
	uebaHourCriticalDays = 14
	// uebaHourRareShare は「珍しい」と見なす活動日割合の上限。
	// この利用者が、その時間帯 (±1時間を含む) に活動した日が全観測日の
	// 5% 未満なら異常とする。
	uebaHourRareShare = 0.05
	// uebaHourNeighbourWeight は隣接ビン (h-1, h+1) を数えるときの重み。
	//
	// **周期性はここで効く。** 24ビンを円環として扱い、23時と0時を隣同士に
	// する。毎晩23時に動く端末が0時に現れても「隣で常習的に活動している」
	// ので珍しくない、と評価される。z-score にはこの概念が無かった。
	uebaHourNeighbourWeight = 0.5
)

// hourProfile は1人の利用者の「時間帯ごとの活動日数」プロファイル。
//
// 日単位で畳むのが要点で、同じ時間帯に何件イベントが来ても1日1回しか数えない。
// これにより、サンプル数が「イベント件数」から「観測日数」に落ちる
// (実測で 533,452/2日 → 24/日 が上限)。
type hourProfile struct {
	days       [24]int // その時間帯に活動した「日」の数
	lastDay    [24]int // その時間帯を最後に数えた日 (epoch day)。同日重複の抑止用
	totalDays  int     // 何らかの活動を観測した日数
	lastAnyDay int
	// started は「lastDay / lastAnyDay を未観測の番兵で埋め終えた」印。
	//
	// 0 を番兵に使えない: epoch day 0 は実在する日付で、ゼロ値のまま
	// 走らせると「その日は既に数えた」と誤判定して初日の畳み込みが効かない
	// (テストで days[9]=529 / totalDays=29 として現れた)。
	// ゼロ値のまま使える型にしておきたいので、コンストラクタではなく
	// observe の中で一度だけ初期化する。
	started bool
}

// hourVerdict は hourProfile.observe の判定結果。
type hourVerdict struct {
	// Judged は「今回このサンプルで判定を行った」ことを示す。
	// 同じ (利用者, 時間帯, 日) の2件目以降は false になり、呼び出し側は
	// 何も書かない。ここが1件あたりの生成量を決めている。
	Judged bool
	// IsAnomaly / Severity は Judged が true のときだけ意味を持つ。
	IsAnomaly bool
	Severity  string
	// Share はこの時間帯 (±1時間込み) の活動日割合。0 = 学習期間中に一度も無い。
	Share float64
	// Score は 0–10 の有界な異常度。z-score と違って発散しない。
	//
	// **有界であることが要件。** ueba_anomalies.score は insider-threat の
	// リスクスコアで SUM されるので、1件が 253 を叩き出す値だと総和が即座に
	// 上限に張り付いて意味を失う (実測で root の総和は 494,025 だった)。
	Score float64
	// ObservedDays は判定時点での学習日数。説明文に載せる。
	ObservedDays int
}

// observe は時刻 t の活動を1件取り込み、必要なら判定を返す。
func (p *hourProfile) observe(t time.Time) hourVerdict {
	day := int(t.Unix() / 86400)
	h := t.Hour()

	if !p.started {
		p.started = true
		for i := range p.lastDay {
			p.lastDay[i] = -1
		}
		p.lastAnyDay = -1
	}

	// 同じ (時間帯, 日) の2件目以降は、プロファイルにも判定にも寄与しない。
	if p.lastDay[h] == day {
		return hourVerdict{}
	}

	// 判定は「今回を数える前」の状態で行う。自分自身をベースラインに混ぜてから
	// 判定していた元実装の問題 (常に自分が平均に寄ってしまう) を避ける。
	prior := p.days
	priorDays := p.totalDays

	if p.lastAnyDay != day {
		p.totalDays++
		p.lastAnyDay = day
	}
	p.days[h]++
	p.lastDay[h] = day

	if priorDays < uebaHourMinLearningDays {
		return hourVerdict{} // 学習期間中は判定しない
	}

	// 円環として、隣接ビンを重み付きで数える。
	eff := float64(prior[h]) +
		uebaHourNeighbourWeight*(float64(prior[(h+23)%24])+float64(prior[(h+1)%24]))
	share := eff / float64(priorDays)

	v := hourVerdict{Judged: true, Share: share, ObservedDays: priorDays}
	switch {
	case eff == 0 && priorDays >= uebaHourCriticalDays:
		v.IsAnomaly, v.Severity, v.Score = true, "critical", 10
	case eff == 0:
		v.IsAnomaly, v.Severity, v.Score = true, "high", 8
	case share < uebaHourRareShare:
		v.IsAnomaly, v.Severity = true, "medium"
		// 閾値に近いほど 0 に、一度も無いほど 10 に近づく線形スコア。
		v.Score = 10 * (1 - share/uebaHourRareShare)
	default:
		v.Severity = "low"
	}
	return v
}

// ─── カウント特徴量: 時間窓集計 ──────────────────────────────

// uebaCountWindow はカウント系メトリクスの集計窓。
//
// 1分に固定しているのは、これが「単位時間あたりの件数」という語の最小の
// 実装だからで、UEBA として意味のある粒度 (mass-encrypt / brute-force の
// バースト) を落とさずに、サンプル数をイベント件数の 1/N に減らせる。
const uebaCountWindow = time.Minute

// countWindow は1つの (利用者, メトリクス) 対の時間窓カウンタ。
//
// 窓が変わった瞬間に、閉じた窓の件数を1サンプルとして吐く。窓が閉じるのは
// 「次の窓の最初のイベントが来たとき」なので、活動が止まると最後の窓は
// 吐かれない。これは意図的で、活動していない時間に 0 を詰めると平均が 0 に
// 寄って、その利用者の実際のバーストが相対的に巨大な z になる。
type countWindow struct {
	bucket int64
	n      float64
}

// observe は1件を数え、閉じた窓があればその件数を (値, true) で返す。
func (w *countWindow) observe(t time.Time) (float64, bool) {
	b := t.UnixNano() / int64(uebaCountWindow)
	if w.bucket == 0 {
		w.bucket, w.n = b, 1
		return 0, false
	}
	if b == w.bucket {
		w.n++
		return 0, false
	}
	closed := w.n
	w.bucket, w.n = b, 1
	return closed, true
}

// ─── まとめ役 ────────────────────────────────────────────────

// uebaFeatures は利用者ごとの特徴量状態を保持する。並行安全。
type uebaFeatures struct {
	mu        sync.Mutex
	hours     map[string]*hourProfile // key: userKey + ":" + metric
	counts    map[string]*countWindow // key: userKey + ":" + metric
	capWarned bool
}

func newUEBAFeatures() *uebaFeatures {
	return &uebaFeatures{
		hours:  make(map[string]*hourProfile),
		counts: make(map[string]*countWindow),
	}
}

// atCap は上限に達しているかを返し、初回だけ警告する。呼び出し側は mu を保持していること。
func (f *uebaFeatures) atCap() bool {
	if len(f.hours)+len(f.counts) < uebaMaxKeys {
		return false
	}
	if !f.capWarned {
		f.capWarned = true
		slog.Warn("ueba: 特徴量の保持上限に達しました。新しい利用者の学習を停止します",
			"limit", uebaMaxKeys)
	}
	return true
}

// observeHour は時刻特徴量を1件取り込む。
func (f *uebaFeatures) observeHour(userKey, metric string, t time.Time) hourVerdict {
	key := userKey + ":" + metric
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.hours[key]
	if !ok {
		if f.atCap() {
			return hourVerdict{}
		}
		p = &hourProfile{}
		f.hours[key] = p
	}
	return p.observe(t)
}

// observeCount はカウント特徴量を1件取り込み、窓が閉じたらその件数を返す。
func (f *uebaFeatures) observeCount(userKey, metric string, t time.Time) (float64, bool) {
	key := userKey + ":" + metric
	f.mu.Lock()
	defer f.mu.Unlock()
	w, ok := f.counts[key]
	if !ok {
		if f.atCap() {
			return 0, false
		}
		w = &countWindow{}
		f.counts[key] = w
	}
	return w.observe(t)
}
