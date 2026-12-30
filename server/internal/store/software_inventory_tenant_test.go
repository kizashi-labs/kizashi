package store

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// endpoint_software はテナント分離から漏れています。
//
// 016 で作られたまま、027 の multi-tenant 化にも、その後の RLS の
// 作り込み (450/451) にも入っていません —— **tenant_id 列も、
// ポリシーもありません**。つまりこの表を単独で読むと、どのテナントで
// 名乗っても全テナントのインベントリが返ります。
//
// 分離は agents 側の agents_tenant_isolation (migration 451、抜け道なし)
// から借りています。ListByAgent / SearchAcrossAgents が agents と
// JOIN しているのはそのためで、**JOIN を外すと漏れます**。
// この検査は、外したら落ちる形で留めるものです。
//
// 借り物なので、agents の方針が緩むとここも緩みます。**endpoint_software
// に tenant_id を持たせるのが本筋**ですが、それは agent 側の報告経路
// (UpsertBatch) まで含めた別の変更になります。
func softwareTenantStore(t *testing.T, pool *pgxpool.Pool) *SoftwareInventoryStore {
	t.Helper()
	return &SoftwareInventoryStore{pool: pool}
}

// seedSoftwareFor は種を撒きます。**tenant_id は明示します** ——
// migration 462 で NOT NULL になったので、省くと 23502 で落ちます
// （落ちるのが正しい姿です。NULL で入れられると、どのテナントからも
// 読めない行が静かにできます）。
func seedSoftwareFor(t *testing.T, pool *pgxpool.Pool, agentID, tenantID, name string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO endpoint_software (agent_id, tenant_id, name, version)
		 VALUES ($1::uuid, $2::uuid, $3, '1.0')`, agentID, tenantID, name); err != nil {
		t.Fatalf("ソフトウェアを作れません: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(),
			`DELETE FROM endpoint_software WHERE agent_id = $1::uuid`, agentID)
	})
}

func TestSoftwareInventoryIsTenantScoped(t *testing.T) {
	owner := rlsPool(t) // 種まきは RLS を素通りできる主体で
	scoped := failClosedPool(t)

	tenantA := makeTenant(t, owner)
	tenantB := makeTenant(t, owner)
	agentA := seedAgentFor(t, owner, tenantA)
	agentB := seedAgentFor(t, owner, tenantB)
	seedSoftwareFor(t, owner, agentA, tenantA, "tenant-a-only-package")
	seedSoftwareFor(t, owner, agentB, tenantB, "tenant-b-only-package")

	s := softwareTenantStore(t, scoped)
	ctxA := WithTenant(context.Background(), tenantA)

	// 一覧（q 無し）に他テナントの行が混ざらないこと。
	items, err := s.SearchAcrossAgents(ctxA, "", SoftwareSearchMaxLimit)
	if err != nil {
		t.Fatalf("SearchAcrossAgents: %v", err)
	}
	sawA, sawB := false, false
	for _, it := range items {
		switch it.Name {
		case "tenant-a-only-package":
			sawA = true
		case "tenant-b-only-package":
			sawB = true
		}
	}
	if !sawA {
		t.Error("自テナントのソフトウェアが一覧に出ません（JOIN が広すぎるのではなく狭すぎます）")
	}
	if sawB {
		t.Error("**他テナントのソフトウェアが一覧に出ました。** agents との JOIN が外れています")
	}

	// 端末 UUID を直接指定しても、他テナントの端末は読めないこと。
	foreign, err := s.ListByAgent(ctxA, agentB)
	if err != nil {
		t.Fatalf("ListByAgent: %v", err)
	}
	if len(foreign) != 0 {
		t.Errorf("**他テナントの端末のインベントリが %d 件読めました。** "+
			"端末 UUID を知っていれば読める状態です", len(foreign))
	}

	// 自テナントの端末は読めること（fail-closed で全部 0 になっていない証拠）。
	own, err := s.ListByAgent(ctxA, agentA)
	if err != nil {
		t.Fatalf("ListByAgent(自テナント): %v", err)
	}
	if len(own) != 1 {
		t.Errorf("自テナントの端末のインベントリが %d 件です（1 件のはず）", len(own))
	}
}

// 書き込み側。**読めない端末に書けてはいけません。**
//
// migration 462 で endpoint_software 自身が tenant_id と方針を持ったので、
// UpsertBatch は agents から tenant_id を写します。写せない
// （＝その接続からその端末が見えない）ときに **0 行 INSERT を成功と読むと、
// この関数は「記録しました」と答えたまま 1 件も書いていません**。
// ソフトウェア一覧は脆弱性の突き合わせ元なので、そのぶんが丸ごと
// 「入っていないソフト」になります。ここはその 3 通りを実測します。
func TestSoftwareInventoryWriteIsTenantScoped(t *testing.T) {
	owner := rlsPool(t)
	scoped := failClosedPool(t)

	tenantA := makeTenant(t, owner)
	tenantB := makeTenant(t, owner)
	agentA := seedAgentFor(t, owner, tenantA)
	agentB := seedAgentFor(t, owner, tenantB)
	t.Cleanup(func() {
		for _, id := range []string{agentA, agentB} {
			_, _ = owner.Exec(context.Background(),
				`DELETE FROM endpoint_software WHERE agent_id = $1::uuid`, id)
		}
	})

	s := softwareTenantStore(t, scoped)
	items := []*SoftwareEntry{{Name: "tenant-scoped-write", Version: "1.0"}}
	ctxA := WithTenant(context.Background(), tenantA)

	// 自テナントの端末には書けて、読める。
	if err := s.UpsertBatch(ctxA, agentA, items); err != nil {
		t.Fatalf("自テナントの端末に書けません: %v", err)
	}
	own, err := s.ListByAgent(ctxA, agentA)
	if err != nil {
		t.Fatalf("ListByAgent: %v", err)
	}
	if len(own) != 1 {
		t.Errorf("書いた 1 件が %d 件として読めます", len(own))
	}

	// 他テナントの端末には書けない。**しかも黙って成功してはいけない。**
	if err := s.UpsertBatch(ctxA, agentB, items); err == nil {
		t.Error("**他テナントの端末への書き込みが成功しました。** " +
			"0 行 INSERT をエラーにしていないか、方針が効いていません")
	}
	var leaked int
	if err := owner.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM endpoint_software WHERE agent_id = $1::uuid`,
		agentB).Scan(&leaked); err != nil {
		t.Fatalf("他テナント側の行数を数えられません: %v", err)
	}
	if leaked != 0 {
		t.Errorf("他テナントの端末に %d 行入りました", leaked)
	}

	// テナントも名乗りも持たない接続からも書けない。
	if err := s.UpsertBatch(context.Background(), agentA, items); err == nil {
		t.Error("**テナントを名乗らない接続から書けました。** " +
			"fail-closed になっていません")
	}

	// 名乗った接続（背景の仕事）からは書ける。**ここが落ちると、
	// エージェントからのインベントリ報告が丸ごと止まります。**
	if err := s.UpsertBatch(WithSystemAccess(context.Background()), agentA, items); err != nil {
		t.Errorf("名乗った接続から書けません: %v", err)
	}

	// 入った行が tenant_id を持っていること（NULL のまま入ると、
	// どのテナントからも読めない行が静かにできます）。
	var nulls int
	if err := owner.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM endpoint_software WHERE agent_id = $1::uuid AND tenant_id IS NULL`,
		agentA).Scan(&nulls); err != nil {
		t.Fatalf("tenant_id の NULL を数えられません: %v", err)
	}
	if nulls != 0 {
		t.Errorf("tenant_id が NULL の行が %d 件入りました", nulls)
	}
}

// スナップショット (software_inventory_snapshots) も同じ形で塞ぎました
// (migration 464)。**差分の元なので、ここが漏れると「いつ何が入った・
// 消えた」という他社の運用の動きまで追えます。**
//
// 書き手は RecordSoftwareSnapshot 1 本だけで、UpsertBatch のトランザクション
// の中から呼ばれます。**0 行 INSERT を成功と読むと、差分の元が書かれないまま
// UpsertBatch が成功します** —— 翌日の差分は「変化なし」になり、その日の
// 変化は二度と分かりません。壊れ方が静かなので、ここで留めます。
func TestSoftwareSnapshotIsTenantScoped(t *testing.T) {
	owner := rlsPool(t)
	scoped := failClosedPool(t)

	tenantA := makeTenant(t, owner)
	tenantB := makeTenant(t, owner)
	agentA := seedAgentFor(t, owner, tenantA)
	agentB := seedAgentFor(t, owner, tenantB)
	t.Cleanup(func() {
		for _, id := range []string{agentA, agentB} {
			_, _ = owner.Exec(context.Background(),
				`DELETE FROM software_inventory_snapshots WHERE agent_id = $1::uuid`, id)
		}
	})

	items := []SoftwareItem{{Name: "snapshot-scoped", Version: "1.0"}}
	ctxA := WithTenant(context.Background(), tenantA)

	// 自テナントの端末には書ける。
	if err := RecordSoftwareSnapshot(ctxA, scoped, agentA, items); err != nil {
		t.Fatalf("自テナントの端末にスナップショットを書けません: %v", err)
	}

	// 他テナントの端末には書けない。**黙って成功してはいけない。**
	if err := RecordSoftwareSnapshot(ctxA, scoped, agentB, items); err == nil {
		t.Error("**他テナントの端末のスナップショットを書けました。** " +
			"0 行 INSERT をエラーにしていないか、方針が効いていません")
	}
	var leaked int
	if err := owner.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM software_inventory_snapshots WHERE agent_id = $1::uuid`,
		agentB).Scan(&leaked); err != nil {
		t.Fatalf("他テナント側の行数を数えられません: %v", err)
	}
	if leaked != 0 {
		t.Errorf("他テナントの端末に %d 行入りました", leaked)
	}

	// テナントも名乗りも持たない接続からは書けない。
	if err := RecordSoftwareSnapshot(context.Background(), scoped, agentA, items); err == nil {
		t.Error("**テナントを名乗らない接続からスナップショットを書けました。** " +
			"fail-closed になっていません")
	}

	// 名乗った接続からは書ける（エージェント報告経路がこれです）。
	if err := RecordSoftwareSnapshot(WithSystemAccess(context.Background()), scoped, agentA, items); err != nil {
		t.Errorf("名乗った接続からスナップショットを書けません: %v", err)
	}

	// 読み出しに他テナントの行が混ざらないこと。**昨日の行**を作って測ります
	// （PreviousSnapshot は「今日より前」を読むので、今日の行では引けません）。
	for _, seed := range []struct{ agent, tenant string }{{agentA, tenantA}, {agentB, tenantB}} {
		if _, err := owner.Exec(context.Background(),
			`INSERT INTO software_inventory_snapshots
			   (agent_id, tenant_id, snapshot_date, software_count, software)
			 VALUES ($1::uuid, $2::uuid, CURRENT_DATE - 1, 1, '[{"name":"yesterday"}]'::jsonb)
			 ON CONFLICT (agent_id, snapshot_date) DO NOTHING`,
			seed.agent, seed.tenant); err != nil {
			t.Fatalf("昨日のスナップショットを作れません: %v", err)
		}
	}
	st := &SoftwareDiffStore{pool: scoped}
	if _, ok, err := st.PreviousSnapshot(ctxA, agentA); err != nil || !ok {
		t.Errorf("自テナントの昨日のスナップショットを読めません: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.PreviousSnapshot(ctxA, agentB); err != nil {
		t.Errorf("PreviousSnapshot(他テナント): %v", err)
	} else if ok {
		t.Error("**他テナントの端末の昨日のスナップショットが読めました。**")
	}
}
