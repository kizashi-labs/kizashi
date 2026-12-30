package store_test

import (
	"context"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 証明書の更新は hostname と CSR しか送らない（agent の RenewCertificate）。
// その行で UpsertAgent が失敗しないこと、そして登録時の値を空で潰さないこと。
//
// 以前は os_type="" が INSERT の行に入り、ON CONFLICT の UPDATE に回る前に
// agents_os_type_check で 23514 になっていた —— 実機の更新は 1 回も成立して
// いなかった（2026-10-14、検証 EC2 で使い捨て端末を使って実測）。
func TestUpsertAgent_UnreportedFieldsKeepTheStoredValues(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	as := store.NewAgentStore(db)

	const id = "7e7e7e7e-1111-4222-8333-444444444444"
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, id)
	})

	if err := as.UpsertAgent(ctx, &store.AgentRow{
		ID: id, Hostname: "WIN-UPSERT", OSType: "windows", OSVersion: "10.0.26100",
		AgentVersion: "1.4.26", IPAddresses: []string{"10.0.0.7"}, Status: "online",
	}); err != nil {
		t.Fatalf("enrol: %v", err)
	}

	// 更新の形: hostname だけ。
	if err := as.UpsertAgent(ctx, &store.AgentRow{ID: id, Hostname: "WIN-UPSERT", Status: "online"}); err != nil {
		t.Fatalf("renewal-shaped upsert failed (this is the 23514 the renewal hit): %v", err)
	}
	var osType, osVersion, agentVersion string
	var ips []string
	if err := db.Pool().QueryRow(ctx, `SELECT os_type, COALESCE(os_version,''), COALESCE(agent_version,''),
		COALESCE(ip_addresses::text[], '{}') FROM agents WHERE id = $1::uuid`, id).
		Scan(&osType, &osVersion, &agentVersion, &ips); err != nil {
		t.Fatal(err)
	}
	if osType != "windows" || osVersion != "10.0.26100" || agentVersion != "1.4.26" || len(ips) != 1 {
		t.Errorf("after an upsert that reported nothing: os_type=%q os_version=%q agent_version=%q ips=%v; "+
			"want the enrolled values kept", osType, osVersion, agentVersion, ips)
	}

	// 申告があれば書き換える。
	if err := as.UpsertAgent(ctx, &store.AgentRow{ID: id, Hostname: "WIN-UPSERT", AgentVersion: "1.4.27", Status: "online"}); err != nil {
		t.Fatal(err)
	}
	_ = db.Pool().QueryRow(ctx, `SELECT COALESCE(agent_version,'') FROM agents WHERE id = $1::uuid`, id).Scan(&agentVersion)
	if agentVersion != "1.4.27" {
		t.Errorf("agent_version = %q, want the reported 1.4.27", agentVersion)
	}
}

// 未申告の os_type で新しい行を作っても、CHECK を通る値が入る。
func TestUpsertAgent_NewRowWithoutOSTypePassesTheCheck(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	as := store.NewAgentStore(db)

	const id = "7e7e7e7e-5555-4666-8777-888888888888"
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, id)
	})
	if err := as.UpsertAgent(ctx, &store.AgentRow{ID: id, Status: "online"}); err != nil {
		t.Fatalf("new row without os_type/hostname: %v", err)
	}
	var osType, hostname string
	if err := db.Pool().QueryRow(ctx, `SELECT os_type, hostname FROM agents WHERE id = $1::uuid`, id).Scan(&osType, &hostname); err != nil {
		t.Fatal(err)
	}
	if osType == "" || hostname == "" {
		t.Errorf("os_type=%q hostname=%q, want CHECK/NOT NULL-safe fallbacks", osType, hostname)
	}
}
