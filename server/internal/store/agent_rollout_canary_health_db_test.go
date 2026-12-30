package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// カナリアの健全性を実スキーマで数えられること（migration 520 の自動昇格の材料）。
//
// ★**新しい健全性の判定は作っていません。** 既存の
// `EDRAgentRolloutAwaitingPromotion` は「カナリアの端末で EDREndpoint* が
// 鳴っていなければ昇格」と案内しています。その名前のアラートは #1371 で
// 入りましたが、Prometheus のアラートなので DB の alerts には書かれません。
// DB にあるのは `AgentHealthAlerter`（`alerts.source='agent_health'`）なので、
// それを数えます。台帳 P1-18。
func TestAgentRolloutStore_CountsCanaryHealthAlerts(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentRolloutStore(db.Pool())
	ctx := context.Background()

	canary := uuidNewStr()
	other := uuidNewStr()
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(ctx, "DELETE FROM alerts WHERE agent_id = ANY($1::uuid[])",
			[]string{canary, other})
		_, _ = db.Pool().Exec(ctx, "DELETE FROM agents WHERE id = ANY($1::uuid[])",
			[]string{canary, other})
	})
	for id, host := range map[string]string{canary: "canary-host-520", other: "other-host-520"} {
		if _, err := db.Pool().Exec(ctx, `
			INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at)
			VALUES ($1::uuid, $2, 'linux', 'online', NOW(), NOW())`, id, host); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
	}

	since := time.Now().Add(-time.Hour)
	hosts := []string{"canary-host-520"}

	// 1. まだ何も無い。
	n, err := s.CountCanaryHealthAlerts(ctx, hosts, since)
	if err != nil {
		t.Fatalf("count(初期): %v", err)
	}
	if n != 0 {
		t.Fatalf("初期の件数 = %d, want 0", n)
	}

	// 2. カナリア以外の端末に出たものは数えない。
	//    **数えると、無関係な端末のせいで昇格が永久に止まります。**
	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO alerts (agent_id, title, description, severity, status, source)
		VALUES ($1::uuid, 'エージェント other-host-520 ヘルス警告', 'x', 5, 'open', 'agent_health')`,
		other); err != nil {
		t.Fatalf("seed alert(other): %v", err)
	}
	n, err = s.CountCanaryHealthAlerts(ctx, hosts, since)
	if err != nil {
		t.Fatalf("count(他端末): %v", err)
	}
	if n != 0 {
		t.Errorf("他端末のアラートを %d 件数えました。カナリアだけを見てください", n)
	}

	// 3. カナリアに出たら数える。
	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO alerts (agent_id, title, description, severity, status, source)
		VALUES ($1::uuid, 'エージェント canary-host-520 ヘルス警告', 'x', 5, 'open', 'agent_health')`,
		canary); err != nil {
		t.Fatalf("seed alert(canary): %v", err)
	}
	n, err = s.CountCanaryHealthAlerts(ctx, hosts, since)
	if err != nil {
		t.Fatalf("count(カナリア): %v", err)
	}
	if n != 1 {
		t.Errorf("カナリアのアラート件数 = %d, want 1。**0 だと不健全な版が全台へ出ます**", n)
	}

	// 4. 健全性以外のアラートは数えない（検知のアラートで昇格を止めない）。
	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO alerts (agent_id, title, description, severity, status, source)
		VALUES ($1::uuid, 'Suspicious Read', 'x', 8, 'open', 'sigma')`, canary); err != nil {
		t.Fatalf("seed alert(sigma): %v", err)
	}
	n, err = s.CountCanaryHealthAlerts(ctx, hosts, since)
	if err != nil {
		t.Fatalf("count(検知込み): %v", err)
	}
	if n != 1 {
		t.Errorf("件数 = %d, want 1。source='agent_health' 以外を数えています", n)
	}

	// 5. 段に入る前のアラートは数えない（前の版の問題で昇格を止めない）。
	n, err = s.CountCanaryHealthAlerts(ctx, hosts, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("count(未来): %v", err)
	}
	if n != 0 {
		t.Errorf("since より前のアラートを %d 件数えました", n)
	}

	// 6. カナリアが空なら **0 ではなくエラー**。
	//    「誰も見ていない」を「健全」と読み替えると、全台へ出ます。
	if _, err := s.CountCanaryHealthAlerts(ctx, nil, since); err == nil {
		t.Error("カナリアが空なのにエラーになりません。0 件と答えると、誰も見ていない版が全台へ出ます")
	}

	// 7. ★リソース圧迫（CPU/メモリ）は数えない。
	//
	//    実測 (2026-11-02): 1.4.36 のカナリアは `win-endpoint-01` 1 台で、
	//    soak 6 時間のあいだに `CPU使用率 97.5% が閾値 90% を超えています` が
	//    1 件立っただけで `halted` になった。この端末はドライバ開発・PoC 用の
	//    箱で CPU が張り付くのが普通なので、**版の中身と無関係にどの版でも
	//    止まる**状態だった。1.4.36 は 15 時間止まり、その間に直したはずの
	//    誤検知（#1721 #1722）が端末に届かなかった。
	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO alerts (agent_id, title, description, severity, status, source)
		VALUES ($1::uuid, 'エージェント canary-host-520' || $2, 'CPU使用率 97.5% が閾値 90% を超えています。', 5, 'open', 'agent_health')`,
		canary, store.AgentHealthResourceTitleSuffix); err != nil {
		t.Fatalf("seed alert(リソース): %v", err)
	}
	n, err = s.CountCanaryHealthAlerts(ctx, hosts, since)
	if err != nil {
		t.Fatalf("count(リソース込み): %v", err)
	}
	if n != 1 {
		t.Errorf("件数 = %d, want 1。リソース圧迫を数えています —— "+
			"ビルド用の箱をカナリアにすると、どの版も soak 中に 1 件拾って止まります", n)
	}

	// 8. **知らない種類の健全性アラートは数える。** 除く側だけを名指しする
	//    ことで、今後足された判定が黙って無視されないようにしています。
	//    （数える種類を列挙する向きにすると、新しい判定が増えたときに
	//    ゲートが素通りして、壊れた版が全台へ出ます）
	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO alerts (agent_id, title, description, severity, status, source)
		VALUES ($1::uuid, 'エージェント canary-host-520 まだ無い種類の警告', 'x', 5, 'open', 'agent_health')`,
		canary); err != nil {
		t.Fatalf("seed alert(未知): %v", err)
	}
	n, err = s.CountCanaryHealthAlerts(ctx, hosts, since)
	if err != nil {
		t.Fatalf("count(未知込み): %v", err)
	}
	if n != 2 {
		t.Errorf("件数 = %d, want 2。知らない種類を数えていません —— "+
			"新しい健全性の判定が増えるたびにゲートが素通りします", n)
	}
}
