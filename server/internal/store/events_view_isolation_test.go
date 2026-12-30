package store

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// `events` のテナント分離が、**書いてあるだけでなく効いていること。**
//
// events は他の 12 表と機構が違います（migration 468 / 469）:
//
//	他の表    RLS + FORCE。所有者ロールでも効く。
//	events    実体は events_raw。同名のビューが絞る。**所有者は縛れない**
//	          ので、前提は「アプリが edr_app で繋いでいること」。
//
// なぜ RLS ではないのかは 468 のヘッダに実測付きで書いてあります
// （TimescaleDB は圧縮と RLS を同時に持てない）。ここで確かめるのは
// **選んだ機構が実際に通り道を塞いでいるか**です。

// viewProtectedBaseName は実体表の名前からビューの名前を作ります。
// 規約は「実体は <ビュー名>_raw」。
func viewProtectedBaseName(raw string) string {
	return strings.TrimSuffix(raw, "_raw")
}

// TestViewProtectedTablesAreActuallyProtected は viewProtectedTables の
// 各エントリについて、通り道が本当に 1 本だけかを実 DB で見ます。
//
// **一覧に名前を書くだけでは通りません。** 書けば ratchet の走査からは
// 外れるので、外れた先で何も確かめないと「例外に登録する」が
// 「保護を外す」と同じ操作になってしまいます。
func TestViewProtectedTablesAreActuallyProtected(t *testing.T) {
	pool := rlsPool(t)
	ctx := context.Background()

	if len(viewProtectedTables) == 0 {
		t.Skip("ビューで絞っている表がありません")
	}

	for raw := range viewProtectedTables {
		view := viewProtectedBaseName(raw)

		// (1) 実体表が実在すること。**負の対照。** 名前が違えば以降の
		// 検査は全部「見つからないので合格」になります。
		var rawKind string
		if err := pool.QueryRow(ctx, `
			SELECT c.relkind FROM pg_class c
			  JOIN pg_namespace n ON n.oid = c.relnamespace
			 WHERE n.nspname = 'public' AND c.relname = $1`, raw).Scan(&rawKind); err != nil {
			t.Fatalf("%s が見つかりません（migration 469 未適用か、名前が変わりました）: %v", raw, err)
		}
		if rawKind != "r" {
			t.Errorf("%s が実体表ではありません（relkind=%s）", raw, rawKind)
		}

		// (2) 同名のビューが被さっていること。
		var def, checkOption string
		if err := pool.QueryRow(ctx, `
			SELECT pg_get_viewdef(c.oid, true),
			       COALESCE((SELECT v.check_option FROM information_schema.views v
			                  WHERE v.table_schema = 'public' AND v.table_name = c.relname), 'NONE')
			  FROM pg_class c
			  JOIN pg_namespace n ON n.oid = c.relnamespace
			 WHERE n.nspname = 'public' AND c.relname = $1 AND c.relkind = 'v'`,
			view).Scan(&def, &checkOption); err != nil {
			t.Fatalf("ビュー %s がありません。**実体だけが残っている状態は、"+
				"読み出し側から見て「全テナントが見える」です**: %v", view, err)
		}

		// (3) ビューがテナントを見ていること。
		//
		// **`USING (true)` 相当を弾くための検査です。** 述語を潰しても
		// 「ビューはある」は真のままなので、中身を見ないと緩めたことに
		// 気づけません（rls_policy_contract_test.go が同じ罠を踏みました）。
		if !strings.Contains(def, "tenant_id") {
			t.Errorf("ビュー %s が tenant_id を見ていません。"+
				"**テナント分離になっていません**:\n  %s", view, def)
		}
		if !strings.Contains(def, "'system'") {
			t.Errorf("ビュー %s に名乗り（`= 'system'`）の項がありません。"+
				"**背景の仕事（検知・相関・保持削除・取り込み）が丸ごと 0 行になります**:\n  %s",
				view, def)
		}

		// (4) 書き込みにも同じ条件が課されていること。
		//
		// check_option が無いと **読めない行を書ける**ビューになります ——
		// 他テナントの tenant_id を載せた INSERT が通ってしまいます。
		if checkOption == "NONE" {
			t.Errorf("ビュー %s に check_option がありません。"+
				"**他テナント宛の行を書き込めます**", view)
		}

		// (5) edr_app が実体に届かないこと。ここが機構の本体です。
		for _, priv := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			var has bool
			if err := pool.QueryRow(ctx,
				`SELECT has_table_privilege('edr_app', $1, $2)`, raw, priv).Scan(&has); err != nil {
				t.Skipf("edr_app ロールがありません（migration 325 未適用）: %v", err)
			}
			if has {
				t.Errorf("edr_app が %s に %s できます。"+
					"**ビューを迂回できるので、絞りは効いていません**", raw, priv)
			}
		}

		// (6) chunk への直接アクセスも塞がっていること。
		//
		// hypertable の実体は `_timescaledb_internal` にあり、**ACL の伝播を
		// 仮定すると穴が残ります**。edr_app は同スキーマに USAGE を持って
		// いるので（検証環境で実測）、chunk に権限が残っていれば
		// `SELECT * FROM _timescaledb_internal._hyper_1_2_chunk` が通ります。
		var leaky []string
		rows, err := pool.Query(ctx, `
			SELECT format('%I.%I', n.nspname, c.relname)
			  FROM pg_class c
			  JOIN pg_namespace n ON n.oid = c.relnamespace
			  JOIN pg_inherits i ON i.inhrelid = c.oid
			  JOIN pg_class p ON p.oid = i.inhparent
			 WHERE p.relname = $1
			   AND has_table_privilege('edr_app', c.oid, 'SELECT')`, raw)
		if err != nil {
			t.Fatalf("chunk を数えられません: %v", err)
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatalf("scan: %v", err)
			}
			leaky = append(leaky, name)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatalf("rows: %v", err)
		}
		if len(leaky) > 0 {
			t.Errorf("edr_app が %s の chunk を直接読めます（%d 件、例: %s）。"+
				"**ビューを通らずに全テナントが読めます** —— この表を塞いだ "+
				"migration の、chunk への REVOKE を確かめてください "+
				"（events_raw は 469 / network_connections_raw は 470）",
				raw, len(leaky), leaky[0])
		}

		// (7) ビューには届くこと。**強すぎる分離も欠陥です。**
		var canRead bool
		if err := pool.QueryRow(ctx,
			`SELECT has_table_privilege('edr_app', $1, 'SELECT')`, view).Scan(&canRead); err != nil {
			t.Fatalf("権限を読めません: %v", err)
		}
		if !canRead {
			t.Errorf("edr_app がビュー %s を読めません。**画面が丸ごと空になります**", view)
		}
	}
}

// TestEventsViewSeparatesTenantsUnderTheAppRole は、実際に行を入れて
// 「自分のテナントだけが見える」ことを確かめます。
//
// (5) までの検査は権限とビュー定義という**構造**を見ています。構造が
// 正しくても述語の向きが逆なら意味が無いので、行で確かめます。
func TestEventsViewSeparatesTenantsUnderTheAppRole(t *testing.T) {
	pool := rlsPool(t)
	ctx := context.Background()

	tenantA, tenantB := makeTenant(t, pool), makeTenant(t, pool)
	agentA, agentB := seedAgentFor(t, pool, tenantA), seedAgentFor(t, pool, tenantB)

	eventA, eventB := uuid.NewString(), uuid.NewString()
	seed, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("接続を取れません: %v", err)
	}
	// 種まきは名乗った接続で。ビューの check_option は所有者にもかかるので、
	// `system` を名乗らないと自分で入れた行を弾かれます。
	if _, err := seed.Exec(ctx, `SELECT set_config('app.tenant_id', 'system', false)`); err != nil {
		seed.Release()
		t.Fatalf("名乗れません: %v", err)
	}
	for _, s := range []struct{ agent, tenant, id string }{
		{agentA, tenantA, eventA},
		{agentB, tenantB, eventB},
	} {
		if _, err := seed.Exec(ctx, `
			INSERT INTO events (time, agent_id, event_type, raw_data, event_id, tenant_id)
			VALUES (NOW(), $1::uuid, 'process', '{"test":"tenant-isolation"}'::jsonb, $2::uuid, $3::uuid)`,
			s.agent, s.id, s.tenant); err != nil {
			seed.Release()
			t.Fatalf("種まきに失敗しました（migration 468/469 未適用かもしれません）: %v", err)
		}
	}
	seed.Release()
	t.Cleanup(func() {
		clean, err := pool.Acquire(context.Background())
		if err != nil {
			return
		}
		defer clean.Release()
		_, _ = clean.Exec(context.Background(), `SELECT set_config('app.tenant_id', 'system', false)`)
		_, _ = clean.Exec(context.Background(),
			`DELETE FROM events WHERE event_id = ANY($1::uuid[])`, []string{eventA, eventB})
	})

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("接続を取れません: %v", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET ROLE edr_app`); err != nil {
		t.Skipf("edr_app ロールがありません（migration 325 未適用）: %v", err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), `RESET ROLE`) }()

	seen := func(t *testing.T, claim string) map[string]bool {
		t.Helper()
		if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', $1, false)`, claim); err != nil {
			t.Fatalf("app.tenant_id を設定できません: %v", err)
		}
		rows, err := conn.Query(ctx,
			`SELECT event_id::text FROM events WHERE event_id = ANY($1::uuid[])`,
			[]string{eventA, eventB})
		if err != nil {
			t.Fatalf("読めません: %v", err)
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatalf("scan: %v", err)
			}
			out[id] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("rows: %v", err)
		}
		return out
	}

	// **先に負の対照。** 名乗れば 2 件とも見えることを確かめないと、
	// 「1 件も見えない」を「分離できている」と読んでしまいます。
	if s := seen(t, "system"); !s[eventA] || !s[eventB] {
		t.Fatalf("名乗った接続からも種まきした行が見えません（A=%v B=%v）。"+
			"**この検査は何も測れていません**", s[eventA], s[eventB])
	}

	if s := seen(t, tenantA); !s[eventA] {
		t.Error("自分のテナントのイベントが見えません。分離が強すぎます")
	} else if s[eventB] {
		t.Error("他テナントのイベントが見えています。**ビューが効いていません**")
	}

	if s := seen(t, tenantB); s[eventA] {
		t.Error("他テナントのイベントが見えています（B 側）。**ビューが効いていません**")
	}

	// 名乗りもテナントも無い接続は 0 行。**忘れたら見えない**が既定です。
	if s := seen(t, ""); len(s) != 0 {
		t.Errorf("テナントも名乗りも無い接続に %d 件見えています（0 件のはず）", len(s))
	}
}

// TestEventsViewRejectsCrossTenantWrite は、他テナント宛の行を書けないこと。
//
// **読めない行が書けるビューは、片道の穴です。** 取り込みが端末のテナントを
// 取り違えたとき、check_option が無ければ黙って別テナントの台帳に積まれます。
func TestEventsViewRejectsCrossTenantWrite(t *testing.T) {
	pool := rlsPool(t)
	ctx := context.Background()

	tenantA, tenantB := makeTenant(t, pool), makeTenant(t, pool)
	agentA := seedAgentFor(t, pool, tenantA)

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("接続を取れません: %v", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET ROLE edr_app`); err != nil {
		t.Skipf("edr_app ロールがありません: %v", err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), `RESET ROLE`) }()

	if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', $1, false)`, tenantA); err != nil {
		t.Fatalf("app.tenant_id を設定できません: %v", err)
	}

	crossID := uuid.NewString()
	_, err = conn.Exec(ctx, `
		INSERT INTO events (time, agent_id, event_type, raw_data, event_id, tenant_id)
		VALUES (NOW(), $1::uuid, 'process', '{}'::jsonb, $2::uuid, $3::uuid)`,
		agentA, crossID, tenantB)
	if err == nil {
		t.Error("テナント A を名乗った接続が、テナント B 宛のイベントを書けました。" +
			"**check_option が効いていません**")
		_, _ = conn.Exec(context.Background(), `SELECT set_config('app.tenant_id', 'system', false)`)
		_, _ = conn.Exec(context.Background(), `DELETE FROM events WHERE event_id = $1::uuid`, crossID)
	}

	// 自分のテナント宛は書けること（分離が強すぎないこと）。
	okID := uuid.NewString()
	if _, err := conn.Exec(ctx, `
		INSERT INTO events (time, agent_id, event_type, raw_data, event_id, tenant_id)
		VALUES (NOW(), $1::uuid, 'process', '{}'::jsonb, $2::uuid, $3::uuid)`,
		agentA, okID, tenantA); err != nil {
		t.Fatalf("自分のテナント宛の書き込みまで拒まれました。**取り込みが止まります**: %v", err)
	}
	// 後片付けはここで済ませる。`t.Cleanup` に置くと `defer conn.Release()`
	// の**あと**に走るので、解放済みの接続を触って panic する。
	_, _ = conn.Exec(ctx, `DELETE FROM events WHERE event_id = $1::uuid`, okID)
}
