package behavioral

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/edr-platform/server/internal/metrics"
)

// 起動直後の空白を埋める。
//
// detection の行動ベースラインはこのプロセスのメモリにだけあり、再起動で空になる。
// 作り直し（BuildBaseline を全端末）が終わるまで CheckProcessAnomaly は判定しない。
// 実測 (2026-11-06, 検証 EC2 の 4 台): 起動から 7 分 39 秒。時間の大半は典型プロセスと
// DNS の上位を 30 日分の生イベントから数える 2 本で、端末 1 台に 2 分を超えることがある
// （単体で測ると 1 秒未満 —— 起動直後はキャッシュが冷えている）。
//
// api の BaselineRebuilder は、同じ数え方（topProcesses）の典型プロセスと信頼度を
// agent_behavioral_baselines に 6 時間ごとに保存している。CheckProcessAnomaly が読むのは
// **典型プロセスの名前があるかどうかと信頼度だけ**なので、起動時にそこから種をまけば
// 判定はすぐ始まる。作り直しが終わった端末から、正規のベースラインで置き換わる。

// storedProcessEntry は agent_behavioral_baselines.typical_processes の 1 件
// （enrich.go の ProcessEntry と同じ形。読むのは名前だけ）。
type storedProcessEntry struct {
	Name string `json:"name"`
}

// seedBaseline は保存済みの 1 行から、未知プロセス判定に足りるベースラインを作る。
//
// TypicalProcesses の値は 0 にする。保存されているのは画面用の割合で、検知側の
// 単位（1 時間あたりの回数）と違う。CheckProcessAnomaly は名前があるかしか見ない。
// Metrics（種別ごとの平均）は持たない。作り直しで埋まる。
func seedBaseline(agentID string, confidence int, typicalProcesses []byte, updated time.Time) (*AgentBaseline, error) {
	var entries []storedProcessEntry
	if len(typicalProcesses) > 0 {
		if err := json.Unmarshal(typicalProcesses, &entries); err != nil {
			return nil, fmt.Errorf("typical_processes を読めません: %w", err)
		}
	}
	procs := make(map[string]float64, len(entries))
	for _, p := range entries {
		if p.Name != "" {
			procs[p.Name] = 0
		}
	}
	return &AgentBaseline{
		AgentID:          agentID,
		UpdatedAt:        updated,
		Metrics:          make(map[ActivityCategory]*BaselineMetric),
		TypicalProcesses: procs,
		TypicalDomains:   make(map[string]float64),
		TypicalPorts:     make(map[int]float64),
		Confidence:       confidence,
		Seeded:           true,
	}, nil
}

// applySeed は種を入れる。**作り直し済みの端末は上書きしない**（そちらが正）。
// 入れたら true。
func (e *Engine) applySeed(b *AgentBaseline) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.baselines[b.AgentID]; ok {
		return false
	}
	if e.baselines == nil {
		e.baselines = make(map[string]*AgentBaseline)
	}
	e.baselines[b.AgentID] = b
	metrics.BehavioralBaselineAgents.Set(float64(len(e.baselines)))
	return true
}

// SeedFromStored は agent_behavioral_baselines のうち maxAge 以内に更新された行から
// 種をまき、入れた端末の数を返す。古い行は使わない（api が止まっていた等で、
// 何日も前の典型プロセスを根拠に判定しないため）。読めない行は飛ばして数える。
//
// **学習期間を変えた後に作られた行だけを使う。** 保存されている信頼度と典型プロセスは
// 作ったときの学習期間で数えたもので、7 日で 100% の行を 30 日に変えた後に使うと、
// いまの設定なら 23% 程度の端末を「学習済み」として判定してしまう。テーブルに学習期間は
// 無いので、settings の baseline_learning_period_days の updated_at（SaveConfig が値の
// 変わったときに進める）より後に更新された行に限る。
func (e *Engine) SeedFromStored(ctx context.Context, maxAge time.Duration) (seeded, skipped int, err error) {
	rows, err := e.pool.Query(ctx, `
		SELECT agent_id::text, confidence_score, typical_processes, last_updated
		FROM agent_behavioral_baselines
		WHERE last_updated >= now() - make_interval(secs => $1)
		  AND last_updated >= COALESCE(
		        (SELECT updated_at FROM settings WHERE key = 'baseline_learning_period_days'),
		        '-infinity'::timestamptz)
	`, maxAge.Seconds())
	if err != nil {
		return 0, 0, fmt.Errorf("保存済みベースラインを読めません: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			agentID string
			conf    int
			procs   []byte
			updated time.Time
		)
		if err := rows.Scan(&agentID, &conf, &procs, &updated); err != nil {
			skipped++
			continue
		}
		b, err := seedBaseline(agentID, conf, procs, updated)
		if err != nil {
			skipped++
			continue
		}
		if e.applySeed(b) {
			seeded++
		}
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return seeded, skipped, err
	}
	return seeded, skipped, nil
}

// 信頼度の数え直しを、効かなかった端末で繰り返さない。
//
// 数え直し（events で件数と日数を数える）は、events_hourly に入らない遅れて届いた
// イベントのために入れた。だが本当に学習が足りない端末（検証 EC2 の ENDPOINT-01 は
// 30 日中 23 日で信頼度 80、しきい値 85）では、何度数え直しても同じ値で、そのたびに
// 30 秒以上かかっていた。上がらなかった端末は recountQuietFor のあいだ数え直さない。
const recountQuietFor = 24 * time.Hour

func (e *Engine) shouldRecount(agentID string, now time.Time) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	until, ok := e.recountQuietUntil[agentID]
	return !ok || !now.Before(until)
}

func (e *Engine) recordRecount(agentID string, improved bool, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if improved {
		delete(e.recountQuietUntil, agentID)
		return
	}
	if e.recountQuietUntil == nil { // NewEngine を通らずに作られた Engine
		e.recountQuietUntil = make(map[string]time.Time)
	}
	e.recountQuietUntil[agentID] = now.Add(recountQuietFor)
}
