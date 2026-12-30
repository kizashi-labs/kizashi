package heartbeat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type scriptedSender struct {
	errs []error
	i    int
}

func (s *scriptedSender) SendHeartbeat(context.Context, *HeartbeatRequest) (*HeartbeatResponse, error) {
	err := s.errs[s.i%len(s.errs)]
	s.i++
	if err != nil {
		return nil, err
	}
	return &HeartbeatResponse{}, nil
}

type okSender struct{}

func (okSender) SendHeartbeat(context.Context, *HeartbeatRequest) (*HeartbeatResponse, error) {
	return &HeartbeatResponse{}, nil
}

func captureWarns(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// ★起動直後の "not connected" だけが WARN に出て、接続後の本当の理由
// （メタデータの日本語で RPC が失敗）は DEBUG に埋もれていた（2026-10-21）。
// 理由が変わったら WARN、落ち続けていれば 1 時間ごとに WARN。
func TestFallbackReportsAChangedReasonAndRemindsHourly(t *testing.T) {
	buf := captureWarns(t)
	clock := time.Unix(1_800_000_000, 0)
	notConnected := errors.New("not connected")
	badMD := errors.New(`header key "x-telemetry-detail" contains value with non-printable ASCII characters`)
	primary := &scriptedSender{errs: []error{notConnected, badMD, badMD, badMD}}
	f := NewFallbackSender(primary, okSender{})
	f.now = func() time.Time { return clock }

	for range 4 { // not connected → badMD ×3（30 秒ごと）
		if _, err := f.SendHeartbeat(context.Background(), &HeartbeatRequest{}); err != nil {
			t.Fatal(err)
		}
		clock = clock.Add(30 * time.Second)
	}
	out := buf.String()
	if !strings.Contains(out, "non-printable") {
		t.Fatalf("接続後の本当の理由が WARN に出ていません:\n%s", out)
	}
	if n := strings.Count(out, "non-printable"); n != 1 {
		t.Fatalf("同じ理由を %d 回出しました（30 秒ごとに埋まります）", n)
	}

	clock = clock.Add(time.Hour)
	primary.errs = []error{badMD}
	if _, err := f.SendHeartbeat(context.Background(), &HeartbeatRequest{}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "non-printable"); n != 2 {
		t.Fatalf("1 時間落ち続けても出し直していません（%d 回）", n)
	}
}

// REST に落ちてもメトリクスを運ぶ。nil は null のまま（0 ＝アイドルに化けさせない）。
func TestHTTPHeartbeatCarriesMetrics(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)

	cpu, used, total := 12.5, 2048.0, 8192.0
	s := NewHTTPSender(srv.URL, "agent-1")
	if _, err := s.SendHeartbeat(context.Background(), &HeartbeatRequest{
		CPUUsage: &cpu, MemoryUsageMB: &used, TotalMemoryMB: &total,
	}); err != nil {
		t.Fatal(err)
	}
	if got["cpu_usage"] != 12.5 || got["memory_usage_mb"] != 2048.0 || got["total_memory_mb"] != 8192.0 {
		t.Fatalf("REST の本文にメトリクスがありません: %v", got)
	}

	if _, err := s.SendHeartbeat(context.Background(), &HeartbeatRequest{}); err != nil {
		t.Fatal(err)
	}
	if v, ok := got["cpu_usage"]; !ok || v != nil {
		t.Fatalf("測れていない CPU は null で送るはず: %v", got["cpu_usage"])
	}
}
