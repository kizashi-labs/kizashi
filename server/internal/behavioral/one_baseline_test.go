package behavioral

import (
	"context"
	"testing"
	"time"
)

// 画面に出るベースラインと、検知が使うベースラインが、同じプロセスを見ていること。
//
// ★**以前は 2 か所が別々に数えていました。** クエリはほぼ同じ形でしたが、
// 検知側にだけ Linux カーネルスレッド（kworker/* など）の除外がありました。
// 同じ端末なのに、**画面には kworker が並び、検知は別の 50 個を見ている**
// 状態です。誤検知を調べようとした人が、存在しないベースラインを根拠に
// 考えることになります。
func TestScreenAndDetectionSeeTheSameProcesses(t *testing.T) {
	pool := covPool(t)
	ctx := context.Background()
	e := &Engine{pool: pool, cfg: DefaultConfig()}

	// events は RLS の代わりにビューでテナントを絞っています
	// (TimescaleDB は圧縮と RLS が排他なため)。名乗らないと WITH CHECK
	// OPTION で弾かれます —— **テストが「書けなかった」ことに気づかず
	// 空のベースラインを見て緑になる**のを避けるため、Exec のエラーは
	// 必ず見ます。
	if _, err := pool.Exec(ctx, `SET app.tenant_id = 'system'`); err != nil {
		t.Fatalf("テナントを名乗れませんでした: %v", err)
	}

	var agentID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO agents (hostname, os_type, status, last_seen)
		VALUES ('one-baseline-test', 'linux', 'online', NOW())
		RETURNING id::text
	`).Scan(&agentID); err != nil {
		t.Fatalf("テスト用エージェントを作れませんでした: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, agentID)
	})

	// 実プロセスとカーネルスレッドを混ぜて入れます。
	insert := func(name string, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			if _, err := pool.Exec(ctx, `
				INSERT INTO events (agent_id, event_type, time, raw_data)
				VALUES ($1::uuid, 'process', NOW() - INTERVAL '1 hour', $2::jsonb)
			`, agentID, `{"process_name":"`+name+`"}`); err != nil {
				t.Fatalf("イベントを入れられませんでした (%s): %v", name, err)
			}
		}
	}
	insert("nginx", 30)
	insert("postgres", 20)
	// カーネルスレッドは連番が付くので、放っておくと上位を埋め尽くします。
	for i := 0; i < 12; i++ {
		insert("kworker/u8:"+string(rune('a'+i)), 5)
	}

	since := time.Now().Add(-24 * time.Hour)

	// 共通の数え方。
	counts, err := topProcesses(ctx, pool, agentID, since)
	if err != nil {
		t.Fatalf("topProcesses: %v", err)
	}
	for _, c := range counts {
		if isLinuxKernelThread(c.Name) {
			t.Errorf("カーネルスレッド %q が残っています。上位を埋め尽くします", c.Name)
		}
	}
	if len(counts) != 2 {
		t.Fatalf("実プロセスが %d 件でした（期待 2: nginx, postgres）", len(counts))
	}

	// 画面側。
	screen, err := buildTypicalProcesses(ctx, e, agentID, since)
	if err != nil {
		t.Fatalf("buildTypicalProcesses: %v", err)
	}
	// 検知側。
	rates := processRates(counts, 30)

	if len(screen) != len(rates) {
		t.Errorf("画面 %d 件 / 検知 %d 件。**同じ端末なのに見ているプロセスの数が違います**",
			len(screen), len(rates))
	}
	for _, entry := range screen {
		if _, ok := rates[entry.Name]; !ok {
			t.Errorf("画面には %q があるのに、検知のベースラインにありません", entry.Name)
		}
	}
	for name := range rates {
		found := false
		for _, entry := range screen {
			if entry.Name == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("検知は %q を見ているのに、画面に出ていません", name)
		}
	}
}

// 単位は別、母集団は同じ。
//
// 画面は「全体に対する割合(%)」、検知は「1 時間あたりの回数」を使います。
// **数え方が同じなら、単位が違っても中身はずれません。**
func TestFrequenciesAndRatesComeFromTheSameCounts(t *testing.T) {
	counts := []ProcessCount{
		{Name: "nginx", Count: 720},    // 30 日 = 720 時間 → 1.0/h
		{Name: "postgres", Count: 360}, // → 0.5/h
	}

	freqs := processFrequencies(counts)
	rates := processRates(counts, 30)

	if len(freqs) != 2 || len(rates) != 2 {
		t.Fatalf("件数が違います: freqs=%d rates=%d", len(freqs), len(rates))
	}
	// 割合: 720/1080 = 66.7%, 360/1080 = 33.3%
	if freqs[0].Name != "nginx" || freqs[0].Frequency < 66 || freqs[0].Frequency > 67 {
		t.Errorf("nginx の割合が %v%% でした（66.7 前後を期待）", freqs[0].Frequency)
	}
	// 回数: 720/720 = 1.0/h
	if got := rates["nginx"]; got < 0.99 || got > 1.01 {
		t.Errorf("nginx の 1 時間あたりが %v でした（1.0 を期待）", got)
	}
	if got := rates["postgres"]; got < 0.49 || got > 0.51 {
		t.Errorf("postgres の 1 時間あたりが %v でした（0.5 を期待）", got)
	}

	// 空でも落ちないこと。
	if got := processFrequencies(nil); len(got) != 0 {
		t.Errorf("空の入力で %d 件返りました", len(got))
	}
	if got := processRates(nil, 0); len(got) != 0 {
		t.Errorf("lookbackDays=0 で %d 件返りました", len(got))
	}
}
