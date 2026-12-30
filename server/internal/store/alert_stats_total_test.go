package store

import (
	"testing"

	"github.com/google/uuid"
)

// TestAlertStatsTotalCountsEveryStatus guards the total against the status list
// drifting away from it.
//
// AlertStats の total は以前 open + investigating + resolved + false_positive の
// 足し算だった。`alerts.status` には **`auto_resolved` もある** ——
// stale_alert_closer / agent_health_alerter / degraded_sensor_recovery の 3 つが
// 書く、正規の状態である。合計に入っていないので、コンソールの総数はその分だけ
// 黙って少なかった。
//
// 検証環境の実測 (2026-09-03): 797,729 件のうち 161,377 件が auto_resolved。
// **総数が 20% 過少**で、しかも表示される数字は「もっともらしい」ままなので、
// 見て気づくことができない。
//
// 判定の作りについて: 「全状態を列挙して合計と突き合わせる」形にはしない。
// それは検査の側にも同じ列挙を置くことになり、状態が増えたときに**両方とも
// 直し忘れて検査が素通りする**。ここでは代わりに、**その状態のアラートを
// 1 件足したときに total が 1 増えるか**だけを見る。列挙を持たないので、
// 新しい状態が増えても検査の側は何も直さなくてよい。
//
// TEST_DATABASE_URL が無ければ飛ばします。単体では出ません。
func TestAlertStatsTotalCountsEveryStatus(t *testing.T) {
	// **`roundtripDB` ではなく、RLS が実際に効くロールで測ります。**
	//
	// `AlertStats` は `FROM alerts` を素で数え、テナントの絞りは RLS に
	// 任せています。ところが `TEST_DATABASE_URL` が指すのは所有者ロール
	// （スーパーユーザ）で、**RLS を無条件で素通り**します。つまりこの検査は
	// **全テナントのアラートを数えていました** —— 他パッケージのテストが
	// 並行して alerts を作ったり消したりすると差分が 1 にならず、
	// **測っている対象と無関係な理由で赤くなります**（2026-09-04 に
	// `go test ./...` で実際に踏んだ。単体では再現しません）。
	//
	// migration 325 の非スーパーユーザ・ロールで繋ぐと RLS が効き、
	// 自分のテナントだけを数えるので、差分は他の走行から独立します。
	pool := appRolePool(t)
	tenant := makeTenant(t, pool)
	ctx := tenantCtx(tenant)
	s := &AlertStore{pool: pool}

	// auto_resolved は「状態の列挙から漏れた」実例。他の状態も同じ形で漏れうるので
	// 代表として open も測り、両方が total に効くことを確かめる。
	for _, status := range []string{"auto_resolved", "open"} {
		t.Run(status, func(t *testing.T) {
			before, err := s.AlertStats(ctx)
			if err != nil {
				t.Fatalf("AlertStats: %v", err)
			}

			id := uuid.NewString()
			if _, err := pool.Exec(ctx,
				`INSERT INTO alerts (id, tenant_id, severity, status, title, source)
				 VALUES ($1, $2, 5, $3, $4, 'test')`,
				id, tenant, status, "stats-total "+id[:8]); err != nil {
				t.Fatalf("アラートを作れません（status=%s）: %v", status, err)
			}
			t.Cleanup(func() {
				_, _ = pool.Exec(ctx, `DELETE FROM alerts WHERE id = $1`, id)
			})

			// **他テナントの雑音を 1 件混ぜます。**
			//
			// 差分が 2 になるなら、`AlertStats` は全テナントを数えて
			// います —— それは「この検査が他の走行に揺さぶられる」と
			// いうことでもあり、実際に `go test ./...` で赤くなりました。
			// 混ぜておけば、素通りに戻ったその場で落ちます。
			noiseTenant := makeTenant(t, pool)
			noiseID := uuid.NewString()
			noiseCtx := tenantCtx(noiseTenant)
			if _, err := pool.Exec(noiseCtx,
				`INSERT INTO alerts (id, tenant_id, severity, status, title, source)
				 VALUES ($1, $2, 5, $3, $4, 'test')`,
				noiseID, noiseTenant, status, "stats-noise "+noiseID[:8]); err != nil {
				t.Fatalf("他テナントのアラートを作れません: %v", err)
			}
			t.Cleanup(func() {
				_, _ = pool.Exec(noiseCtx, `DELETE FROM alerts WHERE id = $1`, noiseID)
			})

			after, err := s.AlertStats(ctx)
			if err != nil {
				t.Fatalf("AlertStats: %v", err)
			}

			if got := after.Total - before.Total; got != 1 {
				t.Errorf("status=%q のアラートを1件足したのに total は %d しか増えていません "+
					"(%d → %d)。この状態が総数から漏れているか、**RLS が素通りして他テナントを数えています**。total は状態の"+
					"足し算ではなく COUNT(*) で数えること——列挙を持つ限り、"+
					"状態が増えるたびに同じ欠落が起きます",
					status, got, before.Total, after.Total)
			}
		})
	}
}

// TestAlertStatsReportsAutoResolvedSeparately は auto_resolved を resolved と
// 混ぜていないことを見る。
//
// 自動クローズは「SOC が処理した件数」ではない。resolved に混ぜると、
// 人が閉じた実績が実態より多く見える（検証環境では resolved 590,942 に対し
// auto_resolved 161,377 で、混ぜると 27% 水増しになる）。
func TestAlertStatsReportsAutoResolvedSeparately(t *testing.T) {
	pool := appRolePool(t)
	tenant := makeTenant(t, pool)
	ctx := tenantCtx(tenant)
	s := &AlertStore{pool: pool}

	before, err := s.AlertStats(ctx)
	if err != nil {
		t.Fatalf("AlertStats: %v", err)
	}

	id := uuid.NewString()
	if _, err := pool.Exec(ctx,
		`INSERT INTO alerts (id, tenant_id, severity, status, title, source)
		 VALUES ($1, $2, 5, 'auto_resolved', $3, 'test')`,
		id, tenant, "stats-auto "+id[:8]); err != nil {
		t.Fatalf("アラートを作れません: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM alerts WHERE id = $1`, id)
	})

	after, err := s.AlertStats(ctx)
	if err != nil {
		t.Fatalf("AlertStats: %v", err)
	}

	if got := after.AutoResolved - before.AutoResolved; got != 1 {
		t.Errorf("auto_resolved が %d しか増えていません (%d → %d)",
			got, before.AutoResolved, after.AutoResolved)
	}
	if got := after.Resolved - before.Resolved; got != 0 {
		t.Errorf("resolved が %d 増えました。自動クローズを人手のクローズに"+
			"混ぜると、SOC の処理実績が実態より多く見えます", got)
	}
}
