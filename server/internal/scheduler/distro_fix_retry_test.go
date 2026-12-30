package scheduler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Ubuntu Security が一時的に絞る（503）のを取り直す。
//
// 実測 (2026-11-09, 検証 EC2): 48 時間で 503 が 204 回・504 が 22 回。1 件ずつ引けば
// 200 で返る。1 回 60 件のうち約半分が落ち、1 件でも落ちると回ごと失敗に数えていたので、
// EDRSchedulerNeverSucceeded が鳴り続けていた。
func newDistroTestSync(t *testing.T, h http.HandlerFunc) *DistroFixSync {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &DistroFixSync{client: srv.Client(), baseURL: srv.URL}
}

// noSleep は待たずに、待とうとした時間を記録する。
func noSleep(waits *[]time.Duration) func(context.Context, time.Duration) error {
	return func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return nil
	}
}

func TestDistroFetchRetriesTransientThenSucceeds(t *testing.T) {
	var calls int32
	var waits []time.Duration
	d := newDistroTestSync(t, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"packages":[]}`))
	})
	_, throttled, err := d.fetchCVEWithRetry(context.Background(), d.ubuntuFeed(), "CVE-2024-3094", noSleep(&waits))
	if err != nil {
		t.Fatalf("503 を 2 回返したあと 200 なのに失敗: %v", err)
	}
	if !throttled {
		t.Error("取り直して取れたとき throttled=false（呼び出し側が間隔を広げない）")
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Errorf("問い合わせ回数 = %d, want 3", got)
	}
	if len(waits) != 2 || waits[0] != distroRetryWaits[0] || waits[1] != distroRetryWaits[1] {
		t.Errorf("待ち = %v, want %v", waits, distroRetryWaits)
	}
}

func TestDistroFetchGivesUpAsTransient(t *testing.T) {
	var calls int32
	var waits []time.Duration
	d := newDistroTestSync(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusGatewayTimeout)
	})
	_, _, err := d.fetchCVEWithRetry(context.Background(), d.ubuntuFeed(), "CVE-2024-3094", noSleep(&waits))
	if !errors.Is(err, errDistroTransient) {
		t.Fatalf("504 が続いたのに一時的な失敗として返らない: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != int32(1+len(distroRetryWaits)) {
		t.Errorf("問い合わせ回数 = %d, want %d", got, 1+len(distroRetryWaits))
	}
}

func TestDistroFetchDoesNotRetryPermanentFailures(t *testing.T) {
	var calls int32
	var waits []time.Duration
	d := newDistroTestSync(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadRequest)
	})
	_, throttled, err := d.fetchCVEWithRetry(context.Background(), d.ubuntuFeed(), "CVE-2024-3094", noSleep(&waits))
	if throttled {
		t.Error("400 で throttled=true")
	}
	if err == nil || errors.Is(err, errDistroTransient) {
		t.Fatalf("400 を一時的な失敗として扱った（または成功にした）: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("400 を取り直した（%d 回）", got)
	}

	// 404 は Ubuntu が追跡していない CVE。失敗でも一時的な失敗でもない。
	d = newDistroTestSync(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	if sts, _, err := d.fetchCVEWithRetry(context.Background(), d.ubuntuFeed(), "CVE-2024-3094", noSleep(&waits)); err != nil || sts != nil {
		t.Errorf("404: sts=%v err=%v, want nil/nil", sts, err)
	}
}

func TestDistroFetchHonoursRetryAfter(t *testing.T) {
	var calls int32
	var waits []time.Duration
	d := newDistroTestSync(t, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"packages":[]}`))
	})
	if _, _, err := d.fetchCVEWithRetry(context.Background(), d.ubuntuFeed(), "CVE-2024-3094", noSleep(&waits)); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 1 || waits[0] != time.Second {
		t.Errorf("Retry-After: 1 に従っていない（待った時間 %v）", waits)
	}
}

// 1 分を超える Retry-After は捨てずに 1 分に縮める（捨てて 5 秒で取り直すと、
// 相手がまだ止まっている間に取り直しを使い切る。PR #1796 のレビュー）。
func TestDistroFetchClampsLongRetryAfter(t *testing.T) {
	var calls int32
	var waits []time.Duration
	d := newDistroTestSync(t, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"packages":[]}`))
	})
	if _, _, err := d.fetchCVEWithRetry(context.Background(), d.ubuntuFeed(), "CVE-2024-3094", noSleep(&waits)); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 1 || waits[0] != distroMaxRetryAfter {
		t.Errorf("Retry-After: 120 で待った時間 %v, want %v", waits, distroMaxRetryAfter)
	}
}
