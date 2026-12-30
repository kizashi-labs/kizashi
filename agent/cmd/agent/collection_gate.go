package main

import (
	"log/slog"
	"sync"

	"github.com/edr-platform/agent/internal/config"
)

// 収集の切り替えを**いまの値**で効かせる。
//
// ## なぜ要るか
//
// `[collection]` の切り替え（`process_monitoring` など）の読み手は、**起動時の
// 1 か所きり**だった。collector を起動するかどうかの判定である:
//
//	if cfg.Collection.NetworkMonitoring && networkCollector != nil { go ... }
//
// ★★**つまり `apply_policy` で「ネットワーク監視」を切っても、走っている収集は
// 止まらなかった。** 控えは残るので効くのは次の再起動からで、画面
// （`/admin/policies`）はそれを何も言っていない —— 運用者は切ったと思う。
// 走査して確かめた（2026-11-30、`origin/main`、`_test.go` を除く agent 全体）:
// `NetworkMonitoring` / `ProcessMonitoring` / `FileMonitoring` /
// `RegistryMonitoring` / `AuthMonitoring` の参照は**どれも 1 か所**で、
// すべて `main.go` の collector 起動判定だった。
//
// ## 何を止めるのか（ここが肝心）
//
// ★**止めるのは「送ること」だけで、センサーは動き続ける。** ETW/eBPF の購読を
// 落として建て直すのは別の話で、落とすと取り逃しが出る（順 29 の実測:
// ETW の消費側を譲らせると、仕事が減る代わりにイベントを落とす）。だから
// **CPU は減らない。** そう言わずに「監視を止めた」と見せると、今度は逆向きの
// 嘘になる。切り替えたときのログにそう書く。
//
// ## 落とす位置（測って決めた）
//
// ★★**プロセスのイベントは、落とす前に `parents.EnrichProcess` を通す。**
// あれは `ParentResolver.Fill` を呼び、**pid → 親・名前の対応表を埋める**
// （「a process event acquires a parent」の単一の場所）。表を埋めずに落とすと、
// **ネットワークやファイルのイベントの親の名前が引けなくなる** —— pid の
// 使い回しで別プロセスを親と名乗る事故（2026-10-28 の WmiPrvSE.exe、重大度 8 の
// 誤報）が戻る。**他のセンサーを静かに劣化させる**ので、順序はこちらに固定する。
//
// 異常スコア（`noteAnomaly`）は**落とす側**に置く。切った種別で端末が勝手に
// 警報を上げるのは、切った意思に反する。
type eventKind string

const (
	kindProcess  eventKind = "process"
	kindFile     eventKind = "file"
	kindNetwork  eventKind = "network"
	kindDNS      eventKind = "dns"
	kindRegistry eventKind = "registry"
	kindAuth     eventKind = "auth"
)

// reportsKind は、いまの設定でその種別を送るかどうかを返す純粋関数。
//
// ★**知らない種別と設定が無いときは送る（fail-open）。** 読めないことを
// 「切られている」と読むと、設定が一瞬読めないだけでテレメトリが止まる
// （P5-40 と同じ規則）。`image_load` と `script` に切り替えは無いので、
// ここでは既定の `true` に落ちる。
func reportsKind(c *config.Config, kind eventKind) bool {
	if c == nil {
		return true
	}
	switch kind {
	case kindProcess:
		return c.Collection.ProcessMonitoring
	case kindFile:
		return c.Collection.FileMonitoring
	case kindNetwork:
		return c.Collection.NetworkMonitoring
	case kindDNS:
		return c.Collection.DNSMonitoring
	case kindRegistry:
		return c.Collection.RegistryMonitoring
	case kindAuth:
		return c.Collection.AuthMonitoring
	default:
		return true
	}
}

// collectionGate asks reportsKind with the CURRENT config and logs transitions.
type collectionGate struct {
	current func() *config.Config

	mu      sync.Mutex
	known   map[eventKind]bool   // 前回の判定（初回は未登録）
	dropped map[eventKind]uint64 // 切られているあいだに送らなかった件数
}

func newCollectionGate(current func() *config.Config) *collectionGate {
	return &collectionGate{
		current: current,
		known:   map[eventKind]bool{},
		dropped: map[eventKind]uint64{},
	}
}

// reports returns whether this kind is reported right now.
//
// ★**変わったときだけ**ログを出す。毎イベント出すと、切った瞬間に
// 秒間 8,000 行（順 24 の実測バースト）を自分で書くことになる。
func (g *collectionGate) reports(kind eventKind) bool {
	if g == nil {
		return true
	}
	var cfg *config.Config
	if g.current != nil {
		cfg = g.current()
	}
	on := reportsKind(cfg, kind)

	g.mu.Lock()
	defer g.mu.Unlock()
	was, seen := g.known[kind]
	g.known[kind] = on
	switch {
	case !on && (!seen || was):
		slog.Warn("収集の切り替えが切られているので、この種別は送りません",
			"kind", string(kind),
			"注意", "センサー自体は動き続けます（CPU は減りません）。完全に止めるには再起動が要ります")
	case on && seen && !was:
		slog.Info("収集の切り替えが入ったので、この種別を再び送ります",
			"kind", string(kind), "送らなかった件数", g.dropped[kind])
		g.dropped[kind] = 0
	}
	if !on {
		g.dropped[kind]++
	}
	return on
}

// droppedCount is for tests and for the heartbeat's self-report.
func (g *collectionGate) droppedCount(kind eventKind) uint64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.dropped[kind]
}
