package ingestion

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/metrics"
)

// 一括挿入に落ちたチャンクを 1 件ずつ書き直したとき、**それでも書けなかった
// 件数だけ**が edr_ingestion_event_insert_failures_total に入ること。
//
// 以前は slog.Warn の 1 行だけだった。agent は Send が成功した時点で
// イベントを手放すので、ここで落ちた分は戻らないのに、外から見えなかった。
func TestInsertEventsOneByOneCountsOnlyLostEvents(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	chunk := []preppedEvent{
		{evtType: "process", evtTime: now, eventID: "11111111-1111-1111-1111-111111111111"},
		{evtType: "poison", evtTime: now, eventID: "22222222-2222-2222-2222-222222222222"},
		{evtType: "network", evtTime: now, eventID: "33333333-3333-3333-3333-333333333333"},
		{evtType: "poison", evtTime: now, eventID: "44444444-4444-4444-4444-444444444444"},
	}

	before := lostCounter(t)
	var tried []string
	lost, _ := insertEventsOneByOne(context.Background(), "agent-1", chunk, func(_ context.Context, p preppedEvent) error {
		tried = append(tried, p.eventID)
		if p.evtType == "poison" {
			// 実物の CHECK 違反は PostgreSQL が 23514 で答える。送り直しても
			// 同じ答えになるので、一時的な失敗（B13）としては扱わない。
			return &pgconn.PgError{Code: "23514", Message: `new row for relation "events" violates check constraint`}
		}
		return nil
	})
	after := lostCounter(t)

	if lost != 2 {
		t.Errorf("失われた件数: want 2, got %d", lost)
	}
	if got := after - before; got != 2 {
		t.Errorf("カウンタの増分: want 2, got %v（落ちた 1 件ずつを数えること）", got)
	}
	// 毒の 1 件で止まらず、残りも書き直していること（切り離しが目的）。
	if len(tried) != len(chunk) {
		t.Errorf("書き直しを試した件数: want %d, got %d", len(chunk), len(tried))
	}
}

// 書き直しで全部救えたときは数えない。チャンクの失敗そのものは損失ではない。
func TestInsertEventsOneByOneDoesNotCountRecoveredChunk(t *testing.T) {
	chunk := []preppedEvent{{evtType: "process"}, {evtType: "dns"}}
	before := lostCounter(t)
	lost, _ := insertEventsOneByOne(context.Background(), "agent-1", chunk, func(context.Context, preppedEvent) error { return nil })
	if lost != 0 {
		t.Errorf("失われた件数: want 0, got %d", lost)
	}
	if got := lostCounter(t) - before; got != 0 {
		t.Errorf("救えたチャンクで数えている: 増分 %v", got)
	}
}

func lostCounter(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.IngestionEventInsertFailures.Write(&m); err != nil {
		t.Fatalf("カウンタを読めない: %v", err)
	}
	return m.GetCounter().GetValue()
}

// B13: DB に届かない失敗は「失われた」と数えず、呼び手に返して通ごと送り直させる。
// 残りは試さない（同じ理由で落ちるだけ）。
func TestInsertEventsOneByOneReturnsTransientFailure(t *testing.T) {
	chunk := []preppedEvent{{evtType: "process"}, {evtType: "dns"}, {evtType: "file"}}
	before := lostCounter(t)
	tried := 0
	lost, err := insertEventsOneByOne(context.Background(), "agent-1", chunk, func(context.Context, preppedEvent) error {
		tried++
		if tried == 2 {
			return errors.New("dial tcp: connection refused")
		}
		return nil
	})
	if err == nil {
		t.Fatal("DB に届かない失敗が返っていません（呼び手が数えて手放します）")
	}
	if lost != 0 || lostCounter(t)-before != 0 {
		t.Errorf("一時的な失敗を損失に数えました: lost=%d", lost)
	}
	if tried != 2 {
		t.Errorf("一時的な失敗の後も書き続けました（%d 件試した）", tried)
	}
}

func TestIsTransientInsertError(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("dial tcp 127.0.0.1:5432: connect: connection refused"), true},
		{context.DeadlineExceeded, true},
		{&pgconn.PgError{Code: "08006"}, true},  // connection_failure
		{&pgconn.PgError{Code: "57P01"}, true},  // admin_shutdown
		{&pgconn.PgError{Code: "57014"}, true},  // query_canceled (statement_timeout)
		{&pgconn.PgError{Code: "53300"}, true},  // too_many_connections
		{&pgconn.PgError{Code: "40P01"}, true},  // deadlock_detected
		{&pgconn.PgError{Code: "23514"}, false}, // check_violation
		{&pgconn.PgError{Code: "22P02"}, false}, // invalid_text_representation
		{&pgconn.PgError{Code: "42501"}, false}, // insufficient_privilege（権限の足し忘れは送り直しで直らない）
	} {
		if got := isTransientInsertError(c.err); got != c.want {
			t.Errorf("isTransientInsertError(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
