package behavioral

import (
	"context"
	"testing"
	"time"
)

// 保存済みの行から作った種で、未知プロセスの判定がすぐ始まる。
//
// typical_processes は api の enrich.go が書く形（[{name, frequency, is_rare}]）。
// CheckProcessAnomaly が読むのは名前があるかと信頼度だけなので、それで足りること。
func TestSeededBaselineEvaluatesUnknownProcesses(t *testing.T) {
	stored := []byte(`[{"name":"svchost.exe","frequency":0.31,"is_rare":false},
		{"name":"explorer.exe","frequency":0.12,"is_rare":false},
		{"name":"powershell.exe","frequency":0.05,"is_rare":false},
		{"name":"conhost.exe","frequency":0.04,"is_rare":false},
		{"name":"cmd.exe","frequency":0.02,"is_rare":true}]`)
	b, err := seedBaseline("agent-seed", 100, stored, time.Now().Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !b.Seeded {
		t.Error("種のベースラインに Seeded が立っていない")
	}
	e := NewEngine(nil)
	if !e.applySeed(b) {
		t.Fatal("空の Engine に種が入らない")
	}

	if a := e.CheckProcessAnomaly("agent-seed", "svchost.exe", `C:\Users\v\AppData\Local\Temp\svchost.exe`); a != nil {
		t.Error("保存済みの典型プロセスを未知と判定した")
	}
	if a := e.CheckProcessAnomaly("agent-seed", "mimikatz.exe", `C:\Users\v\AppData\Local\Temp\mimikatz.exe`); a == nil {
		t.Error("種のベースラインで、Temp から起動した未知プロセスが鳴らない")
	}
}

// 種は、作り直し済みの端末を上書きしない（作り直した方が正）。
func TestApplySeedDoesNotOverwriteBuiltBaseline(t *testing.T) {
	e := NewEngine(nil)
	built := &AgentBaseline{AgentID: "a", Confidence: 100,
		TypicalProcesses: map[string]float64{"x": 1}}
	e.mu.Lock()
	e.baselines["a"] = built
	e.mu.Unlock()

	seed, err := seedBaseline("a", 10, []byte(`[]`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if e.applySeed(seed) {
		t.Error("作り直し済みの端末に種を入れた")
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.baselines["a"] != built {
		t.Error("作り直したベースラインが種で置き換わった")
	}
}

// 壊れた typical_processes は種にしない（読めないものを「典型プロセス無し」と読まない）。
func TestSeedBaselineRejectsUnreadableProcesses(t *testing.T) {
	if _, err := seedBaseline("a", 100, []byte(`{"not":"a list"}`), time.Now()); err == nil {
		t.Error("配列でない typical_processes を受け付けた")
	}
}

// 信頼度を数え直しても上がらなかった端末は、しばらく数え直さない。上がった端末は止めない。
func TestRecountQuietAfterUselessRecount(t *testing.T) {
	e := NewEngine(nil)
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)

	if !e.shouldRecount("endpoint-01", now) {
		t.Fatal("一度も数え直していない端末で数え直さない")
	}
	e.recordRecount("endpoint-01", false, now)
	if e.shouldRecount("endpoint-01", now.Add(6*time.Hour)) {
		t.Error("上がらなかった端末を 6 時間後（次の構築）にまた数え直す")
	}
	if !e.shouldRecount("endpoint-01", now.Add(recountQuietFor)) {
		t.Error("recountQuietFor を過ぎても数え直さない")
	}

	// 上がった端末（遅れて届いたイベントがあった）は止めない。
	e.recordRecount("late", true, now)
	if !e.shouldRecount("late", now.Add(time.Hour)) {
		t.Error("数え直して上がった端末の数え直しを止めた")
	}

	// NewEngine を通らない Engine でも落ちない。
	bare := &Engine{}
	bare.recordRecount("x", false, now)
	if bare.shouldRecount("x", now) {
		t.Error("NewEngine を通らない Engine で記録が効かない")
	}
}

// 学習期間を変えた後に作られた行だけを種にする（DB で確かめる）。
//
// 保存済みの信頼度と典型プロセスは作ったときの学習期間で数えたもので、
// 7 日で 100% の行を 30 日に変えた後に使うと、学習不足の端末を学習済みとして判定する。
func TestSeedFromStoredSkipsRowsBuiltBeforeLearningPeriodChange(t *testing.T) {
	pool := covPool(t)
	ctx := context.Background()
	const (
		before = "00000000-0000-0000-0000-0000000001b1"
		after  = "00000000-0000-0000-0000-0000000001b2"
	)
	for _, id := range []string{before, after} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO agents (id, hostname, os_type, status)
			 VALUES ($1::uuid, $2, 'linux', 'offline') ON CONFLICT (id) DO NOTHING`, id, "seed-"+id); err != nil {
			t.Fatalf("端末を登録できません: %v", err)
		}
	}
	var prev *string
	_ = pool.QueryRow(ctx, `SELECT value FROM settings WHERE key='baseline_learning_period_days'`).Scan(&prev)
	t.Cleanup(func() {
		c := context.Background()
		_, _ = pool.Exec(c, `DELETE FROM agents WHERE id = ANY($1::uuid[])`, []string{before, after})
		if prev == nil {
			_, _ = pool.Exec(c, `DELETE FROM settings WHERE key='baseline_learning_period_days'`)
		} else {
			_, _ = pool.Exec(c, `UPDATE settings SET value=$1 WHERE key='baseline_learning_period_days'`, *prev)
		}
	})

	// 学習期間を 1 時間前に変えた。
	if _, err := pool.Exec(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES ('baseline_learning_period_days', '30', now() - interval '1 hour')
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`); err != nil {
		t.Fatal(err)
	}
	procs := `[{"name":"a"},{"name":"b"},{"name":"c"},{"name":"d"},{"name":"e"}]`
	for id, ago := range map[string]string{before: "2 hours", after: "10 minutes"} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO agent_behavioral_baselines (agent_id, confidence_score, typical_processes, last_updated)
			VALUES ($1::uuid, 100, $2::jsonb, now() - $3::interval)
			ON CONFLICT (agent_id) DO UPDATE SET confidence_score = 100,
			  typical_processes = EXCLUDED.typical_processes, last_updated = EXCLUDED.last_updated`,
			id, procs, ago); err != nil {
			t.Fatalf("保存済みベースラインを入れられません: %v", err)
		}
	}

	e := NewEngine(pool)
	if _, _, err := e.SeedFromStored(ctx, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	e.mu.RLock()
	_, gotBefore := e.baselines[before]
	_, gotAfter := e.baselines[after]
	e.mu.RUnlock()
	if gotBefore {
		t.Error("学習期間を変える前に作られた行を種にした")
	}
	if !gotAfter {
		t.Error("学習期間を変えた後に作られた行を種にしなかった（対照が成り立たない）")
	}
}
