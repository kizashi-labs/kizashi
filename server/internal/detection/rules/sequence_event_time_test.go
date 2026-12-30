package rules

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// 「短時間の大量プロセス生成（コードインジェクション疑い）」。**出荷している本文**
// （rulepacks/core.json）をそのまま読む —— 以前は本文の写しを持っていて、出荷物が
// `action` で絞るようになっても写しは古いまま緑だった（台帳 P4-14）。
func processBurstEngine() *RuleEngine {
	e := NewRuleEngine()
	e.LoadRules([]*DetectionRule{behavioralRule("burst", shippedProcessBurstContent())})
	return e
}

// processStart は起動 1 件。action は**取り込みが実際に書く値**（"create"）にする
// （以前の写しは "start" で、実在しない値だった）。
func processStart(i int) map[string]interface{} {
	return map[string]interface{}{
		"type": "process", "agent_id": "host-1", "platform": "linux",
		"process_name": "sh", "command_line": fmt.Sprintf("sh -c true %d", i), "action": "create",
	}
}

// feedAt は n 件のプロセス起動を「処理としては一気に」流す。i 件目は端末で
// base + i*step に起きた。eventTime=false なら時刻を渡さない（処理した時刻で数える）。
func feedAt(t *testing.T, e *RuleEngine, base time.Time, step time.Duration, n int, eventTime bool) bool {
	t.Helper()
	fired := false
	for i := 0; i < n; i++ {
		at := time.Time{}
		if eventTime {
			at = base.Add(time.Duration(i) * step)
		}
		m, err := e.EvaluateForTenantAt(context.Background(), processStart(i), "", at)
		if err != nil {
			t.Fatalf("EvaluateForTenantAt: %v", err)
		}
		fired = fired || hasRule(m, "burst")
	}
	return fired
}

// 時間窓の規則は、イベントが端末で起きた時刻で窓を数えること。
//
// 実測（2026-12-03、検証 EC2）: detection を 1 分半止めて戻すと、止まっていた間の
// RHEL のプロセス起動が数秒で流し直され、「5 秒以内に 100 件以上のプロセス生成」が
// 鳴った。待機系は同じイベントを実時間で受けていて鳴らさなかった —— 実際には
// 起きていないバーストである。
func TestSequenceWindowCountsEventTime(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	base := time.Now().Add(-10 * time.Minute)

	t.Run("150 秒にわたる起動を一気に流し直しても鳴らない", func(t *testing.T) {
		if feedAt(t, processBurstEngine(), base, time.Second, 150, true) {
			t.Error("1 秒に 1 件の起動を流し直しただけで「5 秒以内に 100 件」が鳴った（処理した時刻で数えている）")
		}
	})
	t.Run("対照: 時刻を渡さなければ処理した時刻で数え、同じ流し直しで鳴る", func(t *testing.T) {
		if !feedAt(t, processBurstEngine(), base, time.Second, 150, false) {
			t.Error("前提: 処理した時刻で数えると流し直しで鳴るはず（この試験が何も測っていない）")
		}
	})
	t.Run("本物のバースト（1.5 秒に 150 件）は端末の時刻で数えても鳴る", func(t *testing.T) {
		if !feedAt(t, processBurstEngine(), base, 10*time.Millisecond, 150, true) {
			t.Error("5 秒以内の 150 件が鳴らない")
		}
	})
}

// 端末の時計が進みすぎている分は、処理した時刻で頭打ちにする。ゼロは処理した時刻。
func TestSequenceClock(t *testing.T) {
	wall := time.Date(2026, 12, 3, 7, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		at   time.Time
		want time.Time
	}{
		{"ゼロは処理した時刻", time.Time{}, wall},
		{"過去はそのまま", wall.Add(-3 * time.Minute), wall.Add(-3 * time.Minute)},
		{"未来は処理した時刻で頭打ち", wall.Add(2 * time.Minute), wall},
	}
	for _, c := range cases {
		if got := sequenceClock(c.at, wall); !got.Equal(c.want) {
			t.Errorf("%s: %v（%v のはず）", c.name, got, c.want)
		}
	}
}

const cooldownBurstRule = `
window: 5s
threshold: 2
event_type: process
group_by: agent_id
cooldown: 300s
`

// 時刻が前後して届いても、窓は正しく数えること（#2209 の Codex の指摘）。
// 取り込みは束を時刻順に並べずに流し、group_by: source_ip の規則は端末をまたぐ。
func TestSequenceWindowToleratesOutOfOrderEvents(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	base := time.Now().Add(-10 * time.Minute)

	// 遅れは刈り込みの猶予（sequenceLateGrace）の内側に置く。外側だと刈り込みで
	// 消えるので、窓の上限を見ているかを測れない。
	t.Run("T に 99 件の後で T−60 秒の 1 件が遅れて届いても鳴らない", func(t *testing.T) {
		e := processBurstEngine()
		if feedAt(t, e, base, 0, 99, true) {
			t.Fatal("前提: 99 件では鳴らない")
		}
		m, err := e.EvaluateForTenantAt(context.Background(), processStart(1000), "", base.Add(-60*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if hasRule(m, "burst") {
			t.Error("窓の外の遅れた 1 件で「5 秒以内に 100 件」が鳴った（窓の上限を見ていない）")
		}
	})
	t.Run("遅れて届いた 1 件が窓を満たすなら鳴る", func(t *testing.T) {
		e := processBurstEngine()
		if feedAt(t, e, base, 0, 99, true) {
			t.Fatal("前提: 99 件では鳴らない")
		}
		// T＋10 秒の新しいイベントを 1 件はさんでから、T の 1 件が遅れて届く。
		if _, err := e.EvaluateForTenantAt(context.Background(), processStart(2000), "", base.Add(10*time.Second)); err != nil {
			t.Fatal(err)
		}
		m, err := e.EvaluateForTenantAt(context.Background(), processStart(3000), "", base)
		if err != nil {
			t.Fatal(err)
		}
		if !hasRule(m, "burst") {
			t.Error("遅れて届いた 1 件で T の 100 件が揃ったのに鳴らない（新しいイベントの陰に隠れた）")
		}
	})
	t.Run("T に 99 件の後で T−1 秒の 1 件が遅れて届いたら、T で終わる窓で鳴る", func(t *testing.T) {
		// 遅れた 1 件の時刻で終わる窓だけを数えると、後ろの 99 件を落として見逃す
		// （#2209 の Codex の 2 つ目の指摘）。
		e := processBurstEngine()
		if feedAt(t, e, base, 0, 99, true) {
			t.Fatal("前提: 99 件では鳴らない")
		}
		m, err := e.EvaluateForTenantAt(context.Background(), processStart(4000), "", base.Add(-time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if !hasRule(m, "burst") {
			t.Error("1 秒以内に 100 件が揃ったのに鳴らない（遅れた 1 件の後ろの窓を数え直していない）")
		}
	})
	t.Run("クールダウンは数え直す窓の終わりの時刻で判定する", func(t *testing.T) {
		// window 5s / threshold 2 / cooldown 300s。T に鳴り、T+301 秒に 1 件、
		// 遅れて T+299 秒の 1 件が届く。T+301 秒で終わる窓に 2 件が揃い、そこは
		// クールダウンの外（#2209 の Codex の指摘）。
		e := NewRuleEngine()
		e.LoadRules([]*DetectionRule{behavioralRule("burst", cooldownBurstRule)})
		if !feedAt(t, e, base, 0, 2, true) {
			t.Fatal("前提: T の 2 件で鳴る")
		}
		if m, _ := e.EvaluateForTenantAt(context.Background(), processStart(10), "", base.Add(301*time.Second)); hasRule(m, "burst") {
			t.Fatal("前提: T+301 秒の 1 件だけでは鳴らない")
		}
		m, err := e.EvaluateForTenantAt(context.Background(), processStart(11), "", base.Add(299*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if !hasRule(m, "burst") {
			t.Error("T+301 秒で終わる窓はクールダウンの外なのに、遅れた 1 件の時刻でクールダウンと判定して捨てた")
		}
	})
}
