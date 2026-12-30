//go:build integration

package detection

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// fakeIncidentCreator は IncidentCreator の最小の実装。本物の incidents 表へ
// 書くが、**何回呼ばれたか**を数える（この試験が測りたいのは「新しく立てたか」）。
type fakeIncidentCreator struct {
	pool      *pgxpool.Pool
	created   int
	linked    int
	escalated int
	linkedIDs map[string]bool
}

func (f *fakeIncidentCreator) CreateCorrelationIncident(
	ctx context.Context, agentID string, signals []TechniqueSignal, alertCount int,
) (string, error) {
	f.created++
	var id string
	err := f.pool.QueryRow(ctx, `
		INSERT INTO incidents (title, description, severity, status, tenant_id)
		VALUES ($1, 'case-reuse-test', 9, 'open', '00000000-0000-0000-0000-000000000001')
		RETURNING id::text`, "case-reuse-test "+agentID).Scan(&id)
	return id, err
}

func (f *fakeIncidentCreator) LinkAlerts(ctx context.Context, incidentID string, alertIDs []string) error {
	f.linked += len(alertIDs)
	if f.linkedIDs == nil {
		f.linkedIDs = map[string]bool{}
	}
	for _, id := range alertIDs {
		f.linkedIDs[id] = true
	}
	return nil
}

// 本物の adapter と**同じ述語**（`WHERE severity < $3`）で引き上げる。
// 下げないことと、競合しないことをここでも同じ形にしておく。
func (f *fakeIncidentCreator) EscalateCorrelationIncident(
	ctx context.Context, incidentID, agentID string, signals []TechniqueSignal, alertCount int,
) error {
	f.escalated++
	_, _, severity := BuildCorrelationIncidentContent(agentID, signals, alertCount)
	_, err := f.pool.Exec(ctx, `
		UPDATE incidents SET severity = $2, updated_at = NOW()
		 WHERE id = $1::uuid AND severity < $2`, incidentID, severity)
	return err
}

// ★**再利用の鍵は「窓の内に最後に見た」ではなく「まだ開いているか」。**
//
// 以前は `upsertCase` の再利用条件が `cg.last_seen_at > NOW() - window`
// （既定 1 時間）だった。**インシデントの寿命は無期限なのに、再利用できる
// 期間は 1 時間**なので、1 時間以上の間が空くと、前のインシデントがまだ
// open のまま同じ端末で 2 件目が立つ。
//
// 検証EC2 の実測 (2026-11-19):
//
//	ip-10-0-0-10      226 件が同時に open（うち重大度 9-10 が 181）
//	correlation_groups 1 端末で 229 本（2026-07-06 以降）
//	生成 約 10 件/日、うち 7〜8 件が重大度 9-10
//	重大度 9-10 で閉じられたのは**累計 1 件**
//
// `StaleIncidentCloser` は重大度 9-10 をわざと閉じない（重大事案を見えなく
// しないため）ので、この経路で立った分は自動では永久に減らない。
//
// **純粋関数では測れない。** 再利用の判定は SQL の述語そのものなので、
// 実データベースに当てないと「窓で絞っている」ことを検出できない。
func TestCorrelationCaseIsReusedWhileTheIncidentIsOpen(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set — skipping correlation case reuse test")
	}
	ctx := context.Background()

	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect to DATABASE_URL: %v", err)
	}
	// t.Cleanup（defer ではない）。defer で閉じると、後片付けが走る時点で
	// プールが閉じており、片付けの SQL が全部 "closed pool" で落ちて
	// 捨てられる（ueba の試験と同じ理由。issue_defer_close_runs_before_t_cleanup）。
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}

	// 後片付け。correlation_groups は incidents を参照するので、先に消す。
	cleanup := func() {
		if _, err := pool.Exec(ctx,
			`DELETE FROM correlation_groups WHERE agent_id LIKE 'case-reuse-%'`); err != nil {
			t.Errorf("後片付けに失敗しました (correlation_groups): %v", err)
		}
		if _, err := pool.Exec(ctx,
			`DELETE FROM incidents WHERE description LIKE 'case-reuse-test%'`); err != nil {
			t.Errorf("後片付けに失敗しました (incidents): %v", err)
		}
	}
	cleanup()
	t.Cleanup(cleanup)

	// 下ごしらえ: open のインシデントと、それを指す端末単位のケースを 1 つ置く。
	// `ageOfCase` はケースの生成からの経過、`lastSeen` は最後に見てからの経過。
	seed := func(t *testing.T, agentID string, ageOfCase, lastSeen time.Duration, status string, severity int) (string, time.Time) {
		t.Helper()
		var incID string
		if err := pool.QueryRow(ctx, `
			INSERT INTO incidents (title, description, severity, status, tenant_id, created_at, updated_at)
			VALUES ($1, 'case-reuse-test', $4, $2,
			        '00000000-0000-0000-0000-000000000001', NOW() - $3::interval, NOW() - $3::interval)
			RETURNING id::text`, "seeded "+agentID, status, ageOfCase.String(), severity).Scan(&incID); err != nil {
			t.Fatalf("インシデントを置けません: %v", err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO correlation_groups
			    (agent_id, mitre_technique, first_seen_at, last_seen_at, alert_count, incident_id)
			VALUES ($1, '*', NOW() - $2::interval, NOW() - $3::interval, 3, $4::uuid)`,
			agentID, ageOfCase.String(), lastSeen.String(), incID); err != nil {
			t.Fatalf("ケースを置けません: %v", err)
		}
		var updated time.Time
		if err := pool.QueryRow(ctx,
			`SELECT updated_at FROM incidents WHERE id = $1::uuid`, incID).Scan(&updated); err != nil {
			t.Fatalf("updated_at を読めません: %v", err)
		}
		return incID, updated
	}

	activity := func(agentID string) agentActivity {
		return agentActivity{
			agentID:    agentID,
			techniques: []string{"T1003.001", "T1021.002", "T1055"},
			// 最大 8 ＋ 後段（資格情報・横展開）を含む 3 戦術で +1 → 重大度 9。
			signals:  []TechniqueSignal{{"T1003.001", 8}, {"T1021.002", 7}, {"T1055", 7}},
			alertIDs: nil, // 紐付けはこの試験の対象外（LinkAlerts は数えるだけ）
			count:    7,
		}
	}

	t.Run("窓を跨いでいても、開いている限り新しく立てない", func(t *testing.T) {
		const agentID = "case-reuse-open"
		incID, before := seed(t, agentID, 2*time.Hour, 90*time.Minute, "open", 9)

		fake := &fakeIncidentCreator{pool: pool}
		ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour) // 窓 1 時間
		ce.upsertCase(ctx, activity(agentID))

		if fake.created != 0 {
			t.Errorf("インシデントを %d 件新しく立てました。"+
				"最後に見てから 90 分（窓 1 時間の外）でも、まだ open なら吸収すること。"+
				"これが 1 端末 226 件の原因でした", fake.created)
		}
		// 吸収したことが読めること。StaleIncidentCloser は updated_at で
		// 経過を測るので、進めないと活動中のケースが「誰も触っていない」
		// として閉じられる。一覧でも古い順に沈む。
		var after time.Time
		if err := pool.QueryRow(ctx,
			`SELECT updated_at FROM incidents WHERE id = $1::uuid`, incID).Scan(&after); err != nil {
			t.Fatalf("updated_at を読めません: %v", err)
		}
		if !after.After(before) {
			t.Errorf("incidents.updated_at が進んでいません（%v → %v）。"+
				"吸収は「このインシデントがいま動いている」という事実なので、"+
				"進めないと自動クローズが活動中のケースを閉じます", before, after)
		}
		// ケース側の件数も更新されること（真の量はここが運ぶ）。
		var cnt int
		if err := pool.QueryRow(ctx,
			`SELECT alert_count FROM correlation_groups WHERE agent_id = $1`, agentID).Scan(&cnt); err != nil {
			t.Fatalf("alert_count を読めません: %v", err)
		}
		if cnt != 7 {
			t.Errorf("correlation_groups.alert_count = %d, want 7", cnt)
		}
	})

	// ★**積み上がりを直すために、重大事案の信号を消しては本末転倒。**
	//
	// #2002 のレビュー指摘（Codex, P2）。再利用を 1 時間から「開いている限り」
	// へ延ばすと、**窓を跨いで来た多段攻撃が、重大度 7 のケースに吸い込まれる。**
	// 以前はそれ自身の重大度 9-10 のインシデントになっていた。
	t.Run("より広い活動を吸収したら重大度を引き上げる", func(t *testing.T) {
		const agentID = "case-reuse-escalate"
		// 技術 1 つで始まったケース（重大度 7）。窓の外で最後に見た。
		incID, _ := seed(t, agentID, 3*time.Hour, 2*time.Hour, "open", 7)

		fake := &fakeIncidentCreator{pool: pool}
		ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour)
		// 資格情報 → 横展開の活動（= 重大度 9）が後から来る。
		ce.upsertCase(ctx, activity(agentID))

		if fake.created != 0 {
			t.Fatalf("インシデントを %d 件立てました、want 0（吸収する側の経路を測る）", fake.created)
		}
		if fake.escalated != 1 {
			t.Errorf("引き上げを %d 回呼びました、want 1", fake.escalated)
		}
		var sev int
		if err := pool.QueryRow(ctx,
			`SELECT severity FROM incidents WHERE id = $1::uuid`, incID).Scan(&sev); err != nil {
			t.Fatalf("severity を読めません: %v", err)
		}
		if sev != 9 {
			t.Errorf("重大度が %d のまま、want 9。"+
				"再利用を延ばした結果、多段攻撃が「反復アラート」の重大度に"+
				"据え置かれています（積み上がりを直して重大事案を消している）", sev)
		}
	})

	t.Run("狭い活動を吸収しても重大度を下げない", func(t *testing.T) {
		const agentID = "case-reuse-nodowngrade"
		// 既に重大度 10 のケース。重大度 9 の活動が来ても下げない。
		incID, _ := seed(t, agentID, 3*time.Hour, 2*time.Hour, "open", 10)

		fake := &fakeIncidentCreator{pool: pool}
		ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour)
		ce.upsertCase(ctx, activity(agentID))

		var sev int
		if err := pool.QueryRow(ctx,
			`SELECT severity FROM incidents WHERE id = $1::uuid`, incID).Scan(&sev); err != nil {
			t.Fatalf("severity を読めません: %v", err)
		}
		if sev != 10 {
			t.Errorf("重大度が %d へ下がりました、want 10。"+
				"測り直しは引き上げだけ —— 下げると、一度起きた重大事案が"+
				"その後の静かな窓で消える", sev)
		}
	})

	t.Run("ケースが古くなりすぎたら新しく立てる", func(t *testing.T) {
		const agentID = "case-reuse-tooold"
		// 生成から 30 日。既定の上限 7 日を超えている。
		seed(t, agentID, 30*24*time.Hour, time.Minute, "open", 9)

		fake := &fakeIncidentCreator{pool: pool}
		ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour)
		ce.upsertCase(ctx, activity(agentID))

		if fake.created != 1 {
			t.Errorf("インシデントを %d 件立てました、want 1。"+
				"開いている限り無期限に吸収すると、ケースが肥大して"+
				"「いつ始まった事案か」が意味を失う", fake.created)
		}
	})

	// ★**立て直すだけでは、前のインシデントが open のまま残る。**
	//
	// 検証EC2 の実測 (2026-12-13): 4 端末で [相関] の open が 84 件
	// （重大度 9-10 が 72）。7 日ごとに 1 件立ち、StaleIncidentCloser は
	// 重大度 9-10 を閉じないので、自動では永久に減らなかった。
	t.Run("立て直したら前のケースを後継へ引き継いで閉じ、重大度を持ち越す", func(t *testing.T) {
		const agentID = "case-reuse-supersede"
		// 前のケースは重大度 10、立て直す今の活動は重大度 9（fake は 9 で立てる）。
		oldInc, _ := seed(t, agentID, 30*24*time.Hour, time.Minute, "open", 10)
		older, _ := seed(t, agentID, 40*24*time.Hour, 8*24*time.Hour, "open", 8)

		fake := &fakeIncidentCreator{pool: pool}
		ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour)
		ce.upsertCase(ctx, activity(agentID))
		if fake.created != 1 {
			t.Fatalf("インシデントを %d 件立てました、want 1（立て直す経路を測る）", fake.created)
		}

		for _, id := range []string{oldInc, older} {
			var status, desc string
			var resolved *time.Time
			if err := pool.QueryRow(ctx,
				`SELECT status, description, resolved_at FROM incidents WHERE id = $1::uuid`, id,
			).Scan(&status, &desc, &resolved); err != nil {
				t.Fatalf("前のインシデントを読めません: %v", err)
			}
			if status != "closed" {
				t.Errorf("前のインシデント %s が %q のまま、want closed。"+
					"立て直すたびに open が 1 件ずつ積み上がる", id, status)
			}
			if resolved == nil {
				t.Errorf("前のインシデント %s の resolved_at が空。閉じた時刻が無いと MTTR の集計から落ちる", id)
			}
			if !strings.Contains(desc, supersededIncidentMark) {
				t.Errorf("前のインシデント %s に引継ぎの印がありません（後から引けない）: %q", id, desc)
			}
		}

		var newSev int
		if err := pool.QueryRow(ctx, `
			SELECT i.severity FROM incidents i
			 WHERE i.title = 'case-reuse-test '||$1 AND i.status = 'open'`, agentID,
		).Scan(&newSev); err != nil {
			t.Fatalf("後継のインシデントを読めません: %v", err)
		}
		if newSev != 10 {
			t.Errorf("後継の重大度 = %d, want 10。前の重大度 10 を閉じて後継が 9 のままだと、"+
				"端末の重大事案の信号が一覧から消える", newSev)
		}
	})

	t.Run("人が触っている前のケースは閉じない", func(t *testing.T) {
		const agentID = "case-reuse-supersede-human"
		investigating, _ := seed(t, agentID, 30*24*time.Hour, time.Minute, "investigating", 9)
		assigned, _ := seed(t, agentID, 31*24*time.Hour, time.Minute, "open", 9)
		var userID string
		if err := pool.QueryRow(ctx, `
			INSERT INTO users (email) VALUES ('case-reuse-' || gen_random_uuid() || '@example.invalid')
			RETURNING id::text`).Scan(&userID); err != nil {
			t.Fatalf("担当者を作れません: %v", err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1::uuid`, userID)
		})
		if _, err := pool.Exec(ctx, `
			UPDATE incidents SET assigned_to = $2::uuid WHERE id = $1::uuid`, assigned, userID); err != nil {
			t.Fatalf("担当者を付けられません: %v", err)
		}

		fake := &fakeIncidentCreator{pool: pool}
		ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour)
		ce.upsertCase(ctx, activity(agentID))

		var st string
		if err := pool.QueryRow(ctx, `SELECT status FROM incidents WHERE id = $1::uuid`, investigating).Scan(&st); err != nil {
			t.Fatalf("読めません: %v", err)
		}
		if st != "investigating" {
			t.Errorf("調査中のインシデントを %q にしました、want investigating（人の判断の途中）", st)
		}
		if err := pool.QueryRow(ctx, `SELECT status FROM incidents WHERE id = $1::uuid`, assigned).Scan(&st); err != nil {
			t.Fatalf("読めません: %v", err)
		}
		if st != "open" {
			t.Errorf("担当者付きのインシデントを %q にしました、want open（人の判断の途中）", st)
		}
	})

	// #2460 の Codex の指摘 (P2)。prev は文の開始時点の版を読むので、
	// 走行中に分析者が担当を付けると、その更新を待った後で**古い判定のまま**
	// 閉じてしまう。UPDATE の WHERE で条件を言い直せば、最新の版で再評価される。
	t.Run("走行中に人が担当を付けた前のケースは閉じない", func(t *testing.T) {
		const agentID = "case-reuse-supersede-race"
		prev, _ := seed(t, agentID, 30*24*time.Hour, time.Minute, "open", 9)
		var userID string
		if err := pool.QueryRow(ctx, `
			INSERT INTO users (email) VALUES ('case-reuse-' || gen_random_uuid() || '@example.invalid')
			RETURNING id::text`).Scan(&userID); err != nil {
			t.Fatalf("担当者を作れません: %v", err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1::uuid`, userID)
		})

		// 分析者の更新を、コミットせずに保持する（行ロックを握る）。
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("トランザクションを始められません: %v", err)
		}
		if _, err := tx.Exec(ctx,
			`UPDATE incidents SET assigned_to = $2::uuid WHERE id = $1::uuid`, prev, userID); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("担当者を付けられません: %v", err)
		}

		fake := &fakeIncidentCreator{pool: pool}
		ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour)
		done := make(chan struct{})
		go func() {
			defer close(done)
			ce.upsertCase(ctx, activity(agentID))
		}()
		// 引継ぎの UPDATE が行ロックで待つところまで進ませてから、分析者の更新を通す。
		time.Sleep(time.Second)
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("コミットできません: %v", err)
		}
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("upsertCase が戻りません")
		}

		var st string
		if err := pool.QueryRow(ctx, `SELECT status FROM incidents WHERE id = $1::uuid`, prev).Scan(&st); err != nil {
			t.Fatalf("読めません: %v", err)
		}
		if st != "open" {
			t.Errorf("走行中に担当が付いたインシデントを %q にしました、want open。"+
				"文の開始時点の版で判定したまま、分析者の更新を上書きしている", st)
		}
	})

	t.Run("閉じたインシデントは再利用しない", func(t *testing.T) {
		const agentID = "case-reuse-closed"
		seed(t, agentID, time.Hour, time.Minute, "closed", 9)

		fake := &fakeIncidentCreator{pool: pool}
		ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour)
		ce.upsertCase(ctx, activity(agentID))

		if fake.created != 1 {
			t.Errorf("インシデントを %d 件立てました、want 1。"+
				"閉じた事案へ後から足すと、閉じた記録が書き換わる", fake.created)
		}
	})

	t.Run("上限は設定で変えられ、0 以下なら既定に戻る", func(t *testing.T) {
		const agentID = "case-reuse-configured"
		// 生成から 30 日。既定 (7 日) では立て直すが、上限を 60 日にすれば吸収する。
		seed(t, agentID, 30*24*time.Hour, time.Minute, "open", 9)

		fake := &fakeIncidentCreator{pool: pool}
		ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour)
		ce.SetCaseMaxAge(60 * 24 * time.Hour)
		ce.upsertCase(ctx, activity(agentID))
		if fake.created != 0 {
			t.Errorf("上限 60 日にしたのに %d 件立てました", fake.created)
		}

		// 0 以下は既定に戻る（設定し忘れと「無期限」を区別する）。
		ce.SetCaseMaxAge(0)
		if ce.caseMaxAge != defaultCaseMaxAge {
			t.Errorf("SetCaseMaxAge(0) で %v、want %v（既定）", ce.caseMaxAge, defaultCaseMaxAge)
		}
	})
}

// 段階 0（docs/design/テナントごとの検知ルールとIOC設計.md）。
//
// アラートは端末のテナントに入るようになった（SaveAlert）。段階 0 より前に既定テナントに
// 作られた開いたケースを、ほかのテナントの端末で再利用すると、**端末のテナントの
// アラートが既定テナントのインシデントに紐付く**（Codex の指摘、#2095）。持ち主の
// テナントからはインシデントが見えず、既定テナントからは紐付いたアラートが見えない。
// テナントが違えば再利用せず、新しく立てる。
func TestCorrelationCaseIsNotReusedAcrossTenants(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set — skipping correlation tenant test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect to DATABASE_URL: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}

	tenant := uuid.NewString()
	agent := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenant, "corr-tenant "+tenant[:8], "corr-tenant-"+tenant[:8]); err != nil {
		t.Fatalf("テナントを作れません: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status, tenant_id) VALUES ($1, $2, 'linux', 'online', $3)`,
		agent, "corr-"+agent[:8], tenant); err != nil {
		t.Fatalf("端末を作れません: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM correlation_groups WHERE agent_id = $1`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM incidents WHERE description = 'case-reuse-test'`)
		_, _ = pool.Exec(bg, `DELETE FROM agents WHERE id = $1`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant)
	})

	// 段階 0 より前の形: 既定テナントの開いたインシデントと、それを指すケース。
	var oldInc string
	if err := pool.QueryRow(ctx, `
		INSERT INTO incidents (title, description, severity, status, tenant_id)
		VALUES ('old', 'case-reuse-test', 8, 'open', '00000000-0000-0000-0000-000000000001')
		RETURNING id::text`).Scan(&oldInc); err != nil {
		t.Fatalf("インシデントを置けません: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO correlation_groups (agent_id, mitre_technique, first_seen_at, last_seen_at, alert_count, incident_id)
		VALUES ($1, '*', NOW() - INTERVAL '1 hour', NOW() - INTERVAL '10 minutes', 3, $2::uuid)`,
		agent, oldInc); err != nil {
		t.Fatalf("ケースを置けません: %v", err)
	}

	fake := &fakeIncidentCreator{pool: pool}
	ce := NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour)
	ce.upsertCase(ctx, agentActivity{agentID: agent, techniques: []string{"T1059"}, count: 3})

	if fake.created != 1 {
		t.Errorf("新しく立てたインシデント = %d, want 1。端末はテナント %s にいるのに、"+
			"既定テナントの開いたケース %s を再利用しました", fake.created, tenant, oldInc)
	}
}

// 段階 0 より前に既定テナントへ入った同じ端末のアラートを、端末のテナントの
// インシデントへ束ねないこと（Codex の指摘、#2095）。束ねると、持ち主のテナントの
// インシデントに RLS で見えないアラートがぶら下がる。
func TestCorrelationAggregatesOnlyTheAgentTenantsAlerts(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set — skipping correlation tenant test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect to DATABASE_URL: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}

	tenant := uuid.NewString()
	agent := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenant, "corr-agg "+tenant[:8], "corr-agg-"+tenant[:8]); err != nil {
		t.Fatalf("テナントを作れません: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status, tenant_id) VALUES ($1, $2, 'linux', 'online', $3)`,
		agent, "corr-agg-"+agent[:8], tenant); err != nil {
		t.Fatalf("端末を作れません: %v", err)
	}
	insertAlert := func(tenantID, tech string) string {
		var id string
		if err := pool.QueryRow(ctx, `
			INSERT INTO alerts (agent_id, severity, status, title, mitre_technique, tenant_id)
			VALUES ($1::uuid, 7, 'open', 'corr-agg', $2, $3::uuid) RETURNING id::text`,
			agent, tech, tenantID).Scan(&id); err != nil {
			t.Fatalf("アラートを置けません: %v", err)
		}
		return id
	}
	own1 := insertAlert(tenant, "T1059")
	own2 := insertAlert(tenant, "T1055")
	legacy := insertAlert("00000000-0000-0000-0000-000000000001", "T1071") // 段階 0 より前の形
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM correlation_groups WHERE agent_id = $1`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM alerts WHERE agent_id = $1::uuid`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM incidents WHERE description = 'case-reuse-test'`)
		_, _ = pool.Exec(bg, `DELETE FROM agents WHERE id = $1`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant)
	})

	fake := &fakeIncidentCreator{pool: pool}
	ce := NewCorrelationEngineWithConfig(pool, fake, 2, time.Hour)
	ce.runOnce(ctx)

	if !fake.linkedIDs[own1] || !fake.linkedIDs[own2] {
		t.Errorf("端末のテナントのアラートが紐付いていません: own1=%v own2=%v",
			fake.linkedIDs[own1], fake.linkedIDs[own2])
	}
	if fake.linkedIDs[legacy] {
		t.Errorf("既定テナントに入っていた古いアラート %s を、端末のテナントのインシデントへ紐付けました", legacy)
	}
}
