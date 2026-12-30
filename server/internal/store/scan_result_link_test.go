package store

import (
	"context"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/srcscan"
)

// 手動スキャンの指示の行は、結果が届いたら結果の状態で閉じる。
//
// 以前は結果が別の行（scan_result）に入るだけで、指示の行は必ず 15 分で
// 期限切れになった（2026-12-16 の RHEL、2026-12-24 の ENDPOINT-01）。

func link(t *testing.T, s *ResponseActionStore, agentID, status string, duration *int) (scanID, resultID string) {
	t.Helper()
	ctx := context.Background()
	resultID, err := s.Record(ctx, agentID, "scan_result", status, "agent", map[string]any{"scanned": 3})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	scanID, err = s.LinkScanResult(ctx, agentID, resultID, status, duration)
	if err != nil {
		t.Fatalf("LinkScanResult: %v", err)
	}
	return scanID, resultID
}

func secs(n int) *int { return &n }

func TestAScanResultClosesTheScanThatProducedIt(t *testing.T) {
	pool, agent := containmentPool(t)
	s := &ResponseActionStore{pool: pool}

	// 期限切れになった後に届いた形。61 分前に出し、60 分走った。
	scan := seedAction(t, pool, agent, "scan", StatusTimeout, 3679)
	got, resultID := link(t, s, agent, StatusCancelled, secs(3600))
	if got != scan {
		t.Fatalf("結び付いた指示 = %q, want %q", got, scan)
	}
	if st, msg := statusOf(t, pool, scan); st != StatusCancelled || msg != nil {
		t.Errorf("指示の行 = %s / %v, want cancelled / 理由なし", st, msg)
	}
	var linked string
	var scanned int
	if err := pool.QueryRow(context.Background(),
		`SELECT details->>'scan_action_id', (details->>'scanned')::int FROM response_actions WHERE id = $1`,
		resultID).Scan(&linked, &scanned); err != nil {
		t.Fatalf("結果の行: %v", err)
	}
	if linked != scan || scanned != 3 {
		t.Errorf("結果の details = %q / %d, want 指示の ID と元の中身", linked, scanned)
	}

	// 閉じた指示は、次の結果に使わない。
	if again, _ := link(t, s, agent, StatusSuccess, secs(3600)); again != "" {
		t.Errorf("閉じた指示 %q にもう一度結び付きました", again)
	}
}

func TestASupersededScanDoesNotCloseTheScanThatReplacedIt(t *testing.T) {
	pool, agent := containmentPool(t)
	s := &ResponseActionStore{pool: pool}
	first := seedAction(t, pool, agent, "scan", StatusDispatched, 300)
	second := seedAction(t, pool, agent, "scan", StatusDispatched, 5)

	if got, _ := link(t, s, agent, StatusCancelled, secs(295)); got != first {
		t.Errorf("置き換えられた側の結果が %q に結び付きました, want %q", got, first)
	}
	if st, _ := statusOf(t, pool, second); st != StatusDispatched {
		t.Errorf("走行中の指示が %s になりました", st)
	}
	if got, _ := link(t, s, agent, StatusSuccess, secs(2)); got != second {
		t.Errorf("2 本目の結果 = %q, want %q", got, second)
	}
}

func TestAScanResultIgnoresScansItCannotBelongTo(t *testing.T) {
	pool, agent := containmentPool(t)
	_, other := containmentPool(t)
	s := &ResponseActionStore{pool: pool}
	seedAction(t, pool, agent, "scan", StatusFailure, 60)       // 送れていない
	seedAction(t, pool, agent, "isolate", StatusDispatched, 60) // スキャンではない
	seedAction(t, pool, agent, "scan", StatusTimeout, 7200)     // 古すぎる
	seedAction(t, pool, other, "scan", StatusDispatched, 60)    // 別の端末
	if got, _ := link(t, s, agent, StatusSuccess, secs(30)); got != "" {
		t.Errorf("無関係な指示 %q に結び付きました", got)
	}
	// 所要時間を送らない古い agent は、上限が無かったので長く遡る。
	if got, _ := link(t, s, agent, StatusSuccess, nil); got == "" {
		t.Error("所要時間の無い結果が、2 時間前の指示に結び付きません")
	}
}

func TestARunningScanIsNotExpiredBeforeItsResultCanArrive(t *testing.T) {
	pool, agent := containmentPool(t)
	s := &ResponseActionStore{pool: pool}
	running := seedAction(t, pool, agent, "scan", StatusDispatched, 61*60)
	lost := seedAction(t, pool, agent, "scan", StatusDispatched, int(ScanResultDeadline.Seconds())+60)
	other := seedAction(t, pool, agent, "isolate", StatusDispatched, 16*60)
	if _, err := s.ExpireStale(context.Background(), 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{running: StatusDispatched, lost: StatusTimeout, other: StatusTimeout} {
		if st, _ := statusOf(t, pool, id); st != want {
			t.Errorf("%s = %s, want %s", id, st, want)
		}
	}
}

// 期限は、端末が走査を打ち切る時間と送り箱の待ち時間の合計より長いこと。
func TestTheScanDeadlineCoversTheAgentsScanBudget(t *testing.T) {
	total := time.Duration(0)
	for path, re := range map[string]string{
		"../../../agent/cmd/agent/main.go": `const manualScanBudget = (\d+) \* time\.Minute`,
		"../ingestion/command_queue.go":    `DefaultCommandTTL = (\d+) \* time\.Minute`,
	} {
		body, err := srcscan.ReadCode(path)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(re).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("%s に %s がありません", path, re)
		}
		n, _ := strconv.Atoi(m[1])
		total += time.Duration(n) * time.Minute
	}
	if ScanResultDeadline <= total {
		t.Errorf("ScanResultDeadline = %v は、走査の上限と待ち時間の合計 %v を超えていません", ScanResultDeadline, total)
	}
}
