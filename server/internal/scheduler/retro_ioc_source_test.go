package scheduler

import (
	"context"
	"strings"
	"testing"
	"time"
)

// レトロ IOC アラートの説明文に、当たった IOC の配布元（feed_hosts、migration 556）を添える。
// 以前は警告から「どの一覧が鳴らしたか」を辿れなかった。
//
// loadNewIOCs から通すこと: 配布元はそこで控える。照合は小文字どうしなので、
// 大文字で格納された IOC（ハッシュ）を後から値で引き直すと取りこぼす（#2019 の指摘）。
func TestRetroAlertNamesTheFeedSource(t *testing.T) {
	h, pool, agentID := retroFixture(t)
	ctx := context.Background()

	const (
		domain = "retro-source.example"
		hash   = "ABCDEF0123456789ABCDEF0123456789" // 大文字で格納された配布元のハッシュ
		manual = "203.0.113.77"                     // 配布元の無い手入力
	)
	for _, seed := range []struct{ typ, value, hosts string }{
		{"domain", domain, "{threatfox.abuse.ch,urlhaus.abuse.ch}"},
		{"hash", hash, "{bazaar.abuse.ch}"},
		{"ip", manual, "{}"},
	} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO ioc_entries (type, value, severity, is_active, first_seen, feed_hosts)
			VALUES ($1, $2, 6, TRUE, NOW(), $3::text[])`, seed.typ, seed.value, seed.hosts); err != nil {
			t.Fatalf("seed ioc %s: %v", seed.value, err)
		}
		v := seed.value
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `DELETE FROM ioc_entries WHERE value=$1`, v)
		})
	}

	seedEvent(t, pool, agentID, "dns", `{"query":"Retro-Source.example"}`)
	seedEvent(t, pool, agentID, "process", `{"process_name":"x.exe","sha256":"`+hash+`"}`)
	seedEvent(t, pool, agentID, "network", `{"dst_ip":"`+manual+`"}`)

	ips, domains, hashes, complete := h.loadNewIOCs(ctx, iocsAfter(time.Now().Add(-time.Hour)))
	if !complete {
		t.Fatal("loadNewIOCs が読み切れませんでした")
	}
	if n, _ := h.huntField(ctx, "dns", "query", true, domains, ipDomainThreat(domains)); n == 0 {
		t.Fatal("ドメイン IOC が過去の DNS イベントに一致しませんでした")
	}
	if n, _ := h.huntField(ctx, "process", "sha256", true, hashes, ipDomainThreat(hashes)); n == 0 {
		t.Fatal("ハッシュ IOC が過去のプロセスイベントに一致しませんでした")
	}
	if n, _ := h.huntField(ctx, "network", "dst_ip", false, ips, ipDomainThreat(ips)); n == 0 {
		t.Fatal("IP IOC が過去のネットワークイベントに一致しませんでした")
	}

	rows, err := pool.Query(ctx, `SELECT title, description FROM alerts WHERE agent_id=$1::uuid AND source='retro_ioc'`, agentID)
	if err != nil {
		t.Fatalf("read alerts: %v", err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var title, desc string
		if err := rows.Scan(&title, &desc); err != nil {
			t.Fatalf("scan: %v", err)
		}
		seen++
		switch {
		case strings.Contains(title, "dns"):
			if !strings.Contains(desc, "出どころ: threatfox.abuse.ch, urlhaus.abuse.ch") {
				t.Errorf("ドメインの配布元が説明文にありません: %q", desc)
			}
		case strings.Contains(title, "process"):
			if !strings.Contains(desc, "出どころ: bazaar.abuse.ch") {
				t.Errorf("大文字で格納されたハッシュの配布元が説明文にありません: %q", desc)
			}
		case strings.Contains(title, "network"):
			if strings.Contains(desc, "出どころ") {
				t.Errorf("配布元の無い IOC に出どころが付いています: %q", desc)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if seen != 3 {
		t.Errorf("レトロアラートが %d 件、want 3", seen)
	}
}
