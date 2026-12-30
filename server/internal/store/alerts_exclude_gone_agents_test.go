package store

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/agentstatus"
	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

// goneTestPool は `TEST_DATABASE_URL`、無ければ `DATABASE_URL` を使う。
//
// ★**DB が無ければ skip する。** それは「検査していない」であって緑ではない
// ので、この試験は**手元で回す前提**（CI の integration は detection と
// scheduler だけを対象にしている）。だから下の形のゲートも別に置いてある。
func goneTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = os.Getenv("DATABASE_URL")
	}
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL / DATABASE_URL 未設定 — DB を使う検査をスキップします")
	}
	pool, err := dbtest.NewSystemPool(context.Background(), dbURL)
	if err != nil {
		t.Fatalf("DB接続に失敗: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func seedAgentWithStatus(t *testing.T, pool *pgxpool.Pool, hostname, status string) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(),
		`INSERT INTO agents (hostname, os_type, status, last_seen)
		 VALUES ($1, 'linux', $2, NOW()) RETURNING id::text`, hostname, status).Scan(&id); err != nil {
		t.Fatalf("端末（%s）を作れません: %v", status, err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = pool.Exec(ctx, `DELETE FROM alerts WHERE agent_id = $1::uuid`, id)
		_, _ = pool.Exec(ctx, `DELETE FROM agents WHERE id = $1::uuid`, id)
	})
	return id
}

func seedAlertFor(t *testing.T, pool *pgxpool.Pool, agentID *string, title string) string {
	t.Helper()
	var id string
	var err error
	if agentID == nil {
		err = pool.QueryRow(context.Background(),
			`INSERT INTO alerts (title, description, severity, status, source)
			 VALUES ($1, 'テスト', 5, 'open', 'test') RETURNING id::text`, title).Scan(&id)
	} else {
		err = pool.QueryRow(context.Background(),
			`INSERT INTO alerts (agent_id, title, description, severity, status, source)
			 VALUES ($1::uuid, $2, 'テスト', 5, 'open', 'test') RETURNING id::text`, *agentID, title).Scan(&id)
	}
	if err != nil {
		t.Fatalf("警報（%s）を作れません: %v", title, err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE id = $1::uuid`, id)
	})
	return id
}

// **これが本題。** 退役端末のアラートが一覧・件数・集計から消え、
// 生きている端末と端末に紐づかないものは残ること。
//
// ★**実 DB で測るしかない。** 述語は `agents` の副問い合わせで、RLS が効く表を
// 読む。テナントが名乗れていなければ 0 行＝述語は常に真＝**絞らない**。
// つまり**黙って効かない**形なので、「文字列が在る」ことを見る走査ゲートでは
// 効いているかどうかが分からない（台帳 P4-33 と同じ構図）。
func TestAlertsOfGoneAgentsAreHiddenFromListAndStats(t *testing.T) {
	pool := goneTestPool(t)
	ctx := context.Background()
	// `NewAlertStore` は `*DB` を取るので、同じ package から直接組む。
	store := &AlertStore{pool: pool}

	marker := fmt.Sprintf("gone-%d", time.Now().UnixNano())
	live := seedAgentWithStatus(t, pool, marker+"-live", "online")

	for _, gone := range agentstatus.Gone {
		id := seedAgentWithStatus(t, pool, marker+"-"+gone, gone)
		seedAlertFor(t, pool, &id, marker+" "+gone+" の警報")
	}
	seedAlertFor(t, pool, &live, marker+" 生存端末の警報")
	seedAlertFor(t, pool, nil, marker+" 端末に紐づかない警報")

	// ① 一覧（と件数）
	//
	// ★**この検査の行だけに絞る（`Search: marker`）。** 以前は表全体
	// （`AlertFilter{Limit: 200}`）を見ていたので、**同じ DB に書く別のパッケージ
	// と同時に走ると数が動いた**。
	//
	// 実測 (2026-11-24、自前 CI ランナー): `件数 4 と一覧 6 件が食い違います` で
	// 落ちた。**件数の方が少なく**、この検査が想定する向き（述語が一覧にだけ効く
	// ＝件数が多い）と逆だった。`ci-selfhosted.yml` は **1 つの DB
	// （`ci_<run_id>_<attempt>`）を全パッケージで共有し、`GOFLAGS: -p=2` で
	// 2 パッケージ同時**に走らせるので、`internal/api/handlers` などが
	// 一覧と件数の 2 クエリの間に書き込み・削除をしていた。
	// **手元で `internal/store` だけを回すと緑**（150 秒）だったのはそのため。
	//
	// ★**絞っても検査の力は落ちない。** `Search` は `buildAlertWhere` に在り、
	// 一覧と件数は**同じ `where` と同じ引数**を使う（`ListAlerts`）。述語を
	// 片方にだけ置けば、絞った中でも件数と一覧が食い違う。
	got, total, err := store.ListAlerts(ctx, AlertFilter{Search: marker, Limit: 200})
	if err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	seen := map[string]bool{}
	for _, a := range got {
		seen[a.Title] = true
	}
	for _, gone := range agentstatus.Gone {
		if seen[marker+" "+gone+" の警報"] {
			t.Errorf("退役端末（%s）の警報が一覧に出ています。"+
				"**画面の未対応が、直しようのない端末のぶんだけ膨らみます**", gone)
		}
	}
	if !seen[marker+" 生存端末の警報"] {
		t.Error("生きている端末の警報が一覧から消えました。**絞りすぎています**")
	}
	if !seen[marker+" 端末に紐づかない警報"] {
		t.Error("端末に紐づかない警報（MDM など）が消えました。" +
			"**agent_id が NULL のものは残さなければなりません**")
	}

	// ★②「件数」も同じ述語で絞れていること。
	//
	// `ListAlerts` は**一覧と件数で別の FROM を書く**ので、片方にだけ述語が
	// 効くと「一覧 9 件・件数 11 件」になる。`buildAlertWhere` に置いたのは
	// そのため。ここでは**一覧の長さと件数が同じ**ことを測る（上限に当たって
	// いない範囲で）。
	if total != len(got) {
		t.Errorf("件数 %d と一覧 %d 件が食い違います。"+
			"**述語が片方にしか効いていません**", total, len(got))
	}

	// ③ 集計（AlertStats）
	//
	// ★**ここは絞れない。** `AlertStats(ctx)` は引数を取らず、**表全体がそのまま
	// コンソールの要約**である（絞り込みを足すのは本番コードの変更になる）。
	// したがって ③④ は ① と**同じ露出が残っている** —— 同じ DB に書く別の
	// パッケージと同時に走ると、`before`/`after` の差に雑音が入る。
	//
	// ★**真因は検査側ではなく CI 側だった**: `ci-selfhosted.yml`（と ci.yml）が
	// 1 つの DB を全パッケージで共有し、`-p=2` で 2 つ同時に走らせていた。
	// 2026-12-05 から CI は `scripts/go-test-pkgdb.sh` で**試験バイナリごとの
	// 複製 DB** に分けている（ci-selfhosted.yml の前半・後半も別々の複製。台帳 P4-37。わざと並行させた
	// 実測で、この検査が 40/40 赤 → 40/40 緑）。**手元で同じ DB を他の
	// パッケージと共有して回すと、今も同じ形で落ちる。**
	// **この検査を緩めて隠さないこと** —— ③④ は「退役端末の警報で要約が動かない」
	// という本物の性質を測っており、2026-11-24 時点でこの形で落ちた記録は無い。
	before, err := store.AlertStats(ctx)
	if err != nil {
		t.Fatalf("AlertStats: %v", err)
	}
	// 退役端末の警報を 1 件増やしても、集計は動かない。
	extra := seedAgentWithStatus(t, pool, marker+"-extra", agentstatus.Deleted)
	seedAlertFor(t, pool, &extra, marker+" 追加の退役端末の警報")
	after, err := store.AlertStats(ctx)
	if err != nil {
		t.Fatalf("AlertStats（2 回目）: %v", err)
	}
	if after.Open != before.Open {
		t.Errorf("退役端末の警報を足したら集計が %d → %d に動きました。"+
			"**AlertStats が端末の生死を見ていません**", before.Open, after.Open)
	}

	// ④ 生きている端末の警報を足すと、集計は動く（絞りすぎの検出）。
	seedAlertFor(t, pool, &live, marker+" 追加の生存端末の警報")
	after2, err := store.AlertStats(ctx)
	if err != nil {
		t.Fatalf("AlertStats（3 回目）: %v", err)
	}
	if after2.Open != after.Open+1 {
		t.Errorf("生きている端末の警報を足したのに集計が %d → %d です（+1 を期待）。"+
			"**絞りすぎか、集計そのものが動いていません**", after.Open, after2.Open)
	}
}
