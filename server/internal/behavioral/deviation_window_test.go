package behavioral

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// 「最近の逸脱」は、窓の中で抑制されていないものだけを数えます。
//
// 以前は anomaly_scores を無条件に `LIMIT 20` で読み、その行数をそのまま
// 異常件数にしていました。結果、
//
//   - 件数が 20 で頭打ちになり、100 件の端末と 4 万件の端末が同じ「20」に
//     見えました（検証EC2 2026-09-07: 3 台が揃って 20、実数は 41,917 / 29,623 /
//     17,708）。
//   - 時間窓が無いため、最後のスコアが 2 か月前の端末も「異常検知」の赤バッジを
//     出し続けました。
//   - 頻度異常検知器がアラートとして落としたノイズ（SSH ログインのたびに動く
//     update-motd-* など）も逸脱として並びました。
//
// この検査は 3 つとも見ます。どれか 1 つを戻すと落ちます。
func TestBuildRecentDeviationsCountsOnlyLiveDeviationsInWindow(t *testing.T) {
	pool := covPool(t)
	ctx := context.Background()
	e := &Engine{pool: pool}

	var agentID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO agents (hostname, os_type, status, last_seen)
		VALUES ('deviation-window-test', 'linux', 'online', NOW())
		RETURNING id::text
	`).Scan(&agentID); err != nil {
		t.Fatalf("テスト用エージェントを作れませんでした: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, agentID)
	})

	// 窓の中・抑制なし: 数えるし、並べる。表示上限より多く入れます。
	const liveCount = deviationDisplayLimit + 12
	// 窓の中・抑制あり: 数えないし、並べない。
	const suppressedCount = 7
	// 窓の外・抑制なし: 数えないし、並べない。
	const staleCount = 5

	insert := func(n int, age time.Duration, suppressed bool) {
		t.Helper()
		for i := 0; i < n; i++ {
			if _, err := pool.Exec(ctx, `
				INSERT INTO anomaly_scores
					(agent_id, process_name, z_score, hour_of_day, event_count, detected_at, suppressed)
				VALUES ($1::uuid, $2, 4.2, 3, 9, NOW() - $3::interval, $4)
			`, agentID, "proc", age.String(), suppressed); err != nil {
				t.Fatalf("異常スコアを入れられませんでした: %v", err)
			}
		}
	}
	insert(liveCount, time.Hour, false)
	insert(suppressedCount, time.Hour, true)
	// 窓の外側は **固定の 40 日前** に置きます。deviationWindow から相対的に
	// 置くと、窓を広げる変更と一緒にテストデータも動いてしまい、窓が消えても
	// 検査が通ります（実測: 窓を 1 年に広げる変異が生き残りました）。
	insert(staleCount, 40*24*time.Hour, false)

	// 上の 40 日が「窓の外」であり続けるための下支え。窓をこれ以上広げるなら、
	// テストデータの側も一緒に見直してください。
	if deviationWindow > 7*24*time.Hour {
		t.Fatalf("deviationWindow が %v になっています。"+
			"行動ベースラインは今のふるまいを見る画面で、窓が広いと"+
			"止まった端末が赤いまま残ります", deviationWindow)
	}

	devs, total, err := buildRecentDeviations(ctx, e, agentID)
	if err != nil {
		t.Fatalf("buildRecentDeviations: %v", err)
	}

	if total != liveCount {
		t.Errorf("逸脱件数が %d 件でした（期待 %d）。"+
			"抑制済み %d 件・窓の外 %d 件を数えていないか、LIMIT が件数の天井に"+
			"なっていないか確かめてください",
			total, liveCount, suppressedCount, staleCount)
	}
	if len(devs) != deviationDisplayLimit {
		t.Errorf("並べた逸脱が %d 件でした（期待 %d）。表示上限と件数は別物です",
			len(devs), deviationDisplayLimit)
	}
	if total == len(devs) && liveCount != deviationDisplayLimit {
		t.Errorf("件数が表示上限に張り付いています（%d）。"+
			"これでは 100 件の端末と 4 万件の端末が同じ数字になります", total)
	}

	// 画面に出る数字は BuildEnrichedBaseline が組み立てた anomaly_count です。
	// buildRecentDeviations が正しい件数を返しても、ここで表示用リストの長さに
	// 取り違えれば元の木阿弥なので、組み立て後の値まで見ます。
	baseline, err := e.BuildEnrichedBaseline(ctx, agentID, 30, nil)
	if err != nil {
		t.Fatalf("BuildEnrichedBaseline: %v", err)
	}
	if baseline.AnomalyCount != liveCount {
		t.Errorf("anomaly_count が %d でした（期待 %d）。"+
			"表示上限 %d に張り付いていないか確かめてください",
			baseline.AnomalyCount, liveCount, deviationDisplayLimit)
	}

	var stored []Deviation
	if err := json.Unmarshal(baseline.RecentDeviations, &stored); err != nil {
		t.Fatalf("recent_deviations を読めませんでした: %v", err)
	}
	if len(stored) != deviationDisplayLimit {
		t.Errorf("保存された逸脱が %d 件でした（期待 %d）", len(stored), deviationDisplayLimit)
	}
}
