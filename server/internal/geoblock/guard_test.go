package geoblock

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/geoip"
	"github.com/gin-gonic/gin"
)

type fakeSource struct {
	snap  Snapshot
	err   error
	calls int
}

func (f *fakeSource) Snapshot(context.Context) (Snapshot, error) {
	f.calls++
	return f.snap, f.err
}

type fakeSink struct {
	mu     sync.Mutex
	events []Event
}

func (f *fakeSink) InsertEvent(_ context.Context, e Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
	return nil
}
func (f *fakeSink) PruneEvents(context.Context, time.Time) (int64, error) { return 0, nil }

type fakeLocator map[string]string

func (f fakeLocator) LookupCtx(_ context.Context, ip string) *geoip.Location {
	if code, ok := f[ip]; ok {
		return &geoip.Location{IP: ip, CountryCode: code}
	}
	return &geoip.Location{IP: ip, CountryCode: "XX"}
}

// drain は待ち行列に入った記録を書き手を回さずに取り出す。
func drain(g *Guard) []Event {
	var out []Event
	for {
		select {
		case e := <-g.events:
			out = append(out, e)
		default:
			return out
		}
	}
}

func serve(t *testing.T, mw gin.HandlerFunc, ip, path string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(mw)
	r.Any("/*p", func(c *gin.Context) { c.String(http.StatusOK, "ok") })
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = ip + ":40000"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func cnBlock(enforce bool) Snapshot {
	return snapWith(true, enforce, ModeBlockListed, map[string]string{"CN": "block"})
}

func TestMiddlewareBlocksWhenEnforced(t *testing.T) {
	g := newGuard(&fakeSource{snap: cnBlock(true)}, &fakeSink{}, fakeLocator{"1.0.1.1": "CN"}, false)
	w := serve(t, g.Middleware(), "1.0.1.1", "/api/v1/alerts")
	if w.Code != http.StatusForbidden {
		t.Fatalf("status=%d want 403", w.Code)
	}
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["code"] != CodeBlocked || body["country"] != "CN" {
		t.Fatalf("本文が違います: %s", w.Body.String())
	}
	ev := drain(g)
	if len(ev) != 1 || !ev[0].Enforced || ev[0].CountryCode != "CN" || ev[0].Path != "/api/v1/alerts" {
		t.Fatalf("記録が違います: %+v", ev)
	}
}

func TestMiddlewareMonitorOnlyRecordsAndPasses(t *testing.T) {
	g := newGuard(&fakeSource{snap: cnBlock(false)}, &fakeSink{}, fakeLocator{"1.0.1.1": "CN"}, false)
	w := serve(t, g.Middleware(), "1.0.1.1", "/api/v1/alerts")
	if w.Code != http.StatusOK {
		t.Fatalf("記録だけなのに止めました: status=%d", w.Code)
	}
	ev := drain(g)
	if len(ev) != 1 || ev[0].Enforced {
		t.Fatalf("記録だけの記録が違います: %+v", ev)
	}
}

func TestMiddlewarePassesOtherCountriesWithoutRecording(t *testing.T) {
	g := newGuard(&fakeSource{snap: cnBlock(true)}, &fakeSink{}, fakeLocator{"8.8.8.8": "US"}, false)
	if w := serve(t, g.Middleware(), "8.8.8.8", "/api/v1/alerts"); w.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", w.Code)
	}
	if ev := drain(g); len(ev) != 0 {
		t.Fatalf("当たっていないのに記録しました: %+v", ev)
	}
}

func TestEventsAreDedupedPerIPAndPath(t *testing.T) {
	g := newGuard(&fakeSource{snap: cnBlock(true)}, &fakeSink{}, fakeLocator{"1.0.1.1": "CN"}, false)
	for i := 0; i < 5; i++ {
		serve(t, g.Middleware(), "1.0.1.1", "/api/v1/auth/login")
	}
	serve(t, g.Middleware(), "1.0.1.1", "/api/v1/alerts")
	if ev := drain(g); len(ev) != 2 {
		t.Fatalf("同じ IP・経路は 1 分に 1 件のはず: %d 件", len(ev))
	}
}

func TestPrefixMiddlewareOnlyJudgesPrefixedPaths(t *testing.T) {
	g := newGuard(&fakeSource{snap: cnBlock(true)}, &fakeSink{}, fakeLocator{"1.0.1.1": "CN"}, false)
	mw := g.PrefixMiddleware("/api/v1/auth/", "/ws")
	for path, want := range map[string]int{
		"/api/v1/auth/login":             http.StatusForbidden,
		"/ws/alerts":                     http.StatusForbidden,
		"/api/v1/agents/a1/heartbeat":    http.StatusOK, // 端末の経路は掛けない
		"/api/v1/process-rules/agent/a1": http.StatusOK,
		"/health":                        http.StatusOK,
	} {
		if w := serve(t, mw, "1.0.1.1", path); w.Code != want {
			t.Errorf("%s: status=%d want %d", path, w.Code, want)
		}
	}
}

func TestFailsOpenWhenConfigNeverLoaded(t *testing.T) {
	g := newGuard(&fakeSource{err: errors.New("db down")}, &fakeSink{}, fakeLocator{"1.0.1.1": "CN"}, false)
	if w := serve(t, g.Middleware(), "1.0.1.1", "/api/v1/alerts"); w.Code != http.StatusOK {
		t.Fatalf("設定を読めないのに止めました: status=%d", w.Code)
	}
}

func TestKeepsLastGoodSnapshotOnError(t *testing.T) {
	src := &fakeSource{snap: cnBlock(true)}
	g := newGuard(src, &fakeSink{}, fakeLocator{"1.0.1.1": "CN"}, false)
	clock := time.Now()
	g.now = func() time.Time { return clock }
	serve(t, g.Middleware(), "1.0.1.1", "/a")
	src.err = errors.New("db down")
	clock = clock.Add(snapshotTTL + time.Second)
	if w := serve(t, g.Middleware(), "1.0.1.1", "/b"); w.Code != http.StatusForbidden {
		t.Fatalf("読めないときは前に読めた設定で判定するはず: status=%d", w.Code)
	}
}

func TestSnapshotIsCachedAndInvalidated(t *testing.T) {
	src := &fakeSource{snap: cnBlock(true)}
	g := newGuard(src, &fakeSink{}, fakeLocator{}, false)
	g.Current(context.Background())
	g.Current(context.Background())
	if src.calls != 1 {
		t.Fatalf("15 秒以内は読み直さないはず: %d 回", src.calls)
	}
	g.Invalidate()
	g.Current(context.Background())
	if src.calls != 2 {
		t.Fatalf("Invalidate の後は読み直すはず: %d 回", src.calls)
	}
}

func TestDisabledByEnvPassesEverything(t *testing.T) {
	g := newGuard(&fakeSource{snap: cnBlock(true)}, &fakeSink{}, fakeLocator{"1.0.1.1": "CN"}, true)
	if w := serve(t, g.Middleware(), "1.0.1.1", "/api/v1/alerts"); w.Code != http.StatusOK {
		t.Fatalf("非常口なのに止めました: status=%d", w.Code)
	}
}

func TestNilGuardPassesEverything(t *testing.T) {
	var g *Guard
	if w := serve(t, g.Middleware(), "1.0.1.1", "/api/v1/alerts"); w.Code != http.StatusOK {
		t.Fatalf("status=%d", w.Code)
	}
	if w := serve(t, g.PrefixMiddleware("/api/v1/auth/"), "1.0.1.1", "/api/v1/auth/login"); w.Code != http.StatusOK {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestJudgedOnceWhenBothMiddlewaresApply(t *testing.T) {
	g := newGuard(&fakeSource{snap: cnBlock(false)}, &fakeSink{}, fakeLocator{"1.0.1.1": "CN"}, false)
	// 呼ぶたびに 2 分進む時計。重複除け（1 分）では 2 回目を落とせないので、
	// 1 件になるのは「同じ要求を二度判定しない」印のおかげだけになる。
	clock := time.Now()
	g.now = func() time.Time { clock = clock.Add(2 * time.Minute); return clock }
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/x", nil)
	c.Request.RemoteAddr = "1.0.1.1:1"
	g.handle(c)
	g.handle(c)
	if ev := drain(g); len(ev) != 1 {
		t.Fatalf("1 回の要求で %d 件記録しました", len(ev))
	}
}

func TestTruncateKeepsValidUTF8AndDropsNUL(t *testing.T) {
	if got := truncate("ab\x00c", 10); got != "abc" {
		t.Fatalf("NUL を落としていません: %q", got)
	}
	if got := truncate("あいう", 4); got != "あ" {
		t.Fatalf("文字の途中で切っています: %q", got)
	}
}

func recentLen(g *Guard) int {
	g.recentMu.Lock()
	defer g.recentMu.Unlock()
	return len(g.recent)
}

// 経路は相手が決める（存在しない `/api/v1/auth/<任意>` でも来る）ので、重複除けは
// 上限を超えて溜まってはいけない（Codex の指摘、#2282）。
func TestRecentDedupIsBounded(t *testing.T) {
	g := newGuard(&fakeSource{snap: cnBlock(true)}, &fakeSink{}, fakeLocator{}, false)
	for i := 0; i < recentCap*2+7; i++ {
		g.record(Event{IP: "1.0.1.1", Path: "/api/v1/auth/x" + strconv.Itoa(i)})
		drain(g)
	}
	if n := recentLen(g); n > recentCap {
		t.Fatalf("重複除けが上限 %d を超えました: %d 件", recentCap, n)
	}
}

// 満杯のときは、まず期限の過ぎたものから捨てる（効いている重複除けは残す）。
func TestRecentDedupEvictsExpiredFirst(t *testing.T) {
	g := newGuard(&fakeSource{snap: cnBlock(true)}, &fakeSink{}, fakeLocator{}, false)
	base := time.Unix(1_800_000_000, 0)
	g.now = func() time.Time { return base }
	for i := 0; i < recentCap-1; i++ {
		g.record(Event{IP: "1.0.1.1", Path: "/old" + strconv.Itoa(i)})
		drain(g)
	}
	g.now = func() time.Time { return base.Add(eventDedup + time.Second) }
	g.record(Event{IP: "1.0.1.1", Path: "/fresh"})
	g.record(Event{IP: "1.0.1.1", Path: "/fresh2"}) // ここで満杯 → 古いものだけ捨てる
	drain(g)
	g.record(Event{IP: "1.0.1.1", Path: "/fresh"})
	if ev := drain(g); len(ev) != 0 {
		t.Fatalf("効いている重複除けまで捨てました: %+v", ev)
	}
	if n := recentLen(g); n != 2 {
		t.Fatalf("期限の過ぎたものが残っています: %d 件", n)
	}
}

type countingLocator struct {
	calls       int
	unavailable bool
}

func (c *countingLocator) LookupCtx(_ context.Context, ip string) *geoip.Location {
	c.calls++
	if c.unavailable {
		return &geoip.Location{IP: ip, CountryCode: "XX", Unavailable: true}
	}
	return &geoip.Location{IP: ip, CountryCode: "CN"}
}

// 引けなかった結果を 1 時間覚えると、引き先が戻ってもその IP は素通りのまま
// （Codex の指摘、#2282）。失敗は 1 分だけ覚える。
func TestFailedLookupIsCachedBriefly(t *testing.T) {
	loc := &countingLocator{unavailable: true}
	g := newGuard(&fakeSource{snap: cnBlock(true)}, &fakeSink{}, loc, false)
	base := time.Unix(1_800_000_000, 0)
	g.now = func() time.Time { return base }
	if c := g.Country(context.Background(), "1.0.1.1"); c != "XX" {
		t.Fatalf("引けないのに %q", c)
	}
	g.Country(context.Background(), "1.0.1.1")
	if loc.calls != 1 {
		t.Fatalf("1 分以内は引き直さないはず: %d 回", loc.calls)
	}
	loc.unavailable = false
	g.now = func() time.Time { return base.Add(countryFailTTL + time.Second) }
	if c := g.Country(context.Background(), "1.0.1.1"); c != "CN" {
		t.Fatalf("引き先が戻った後も %q のまま", c)
	}
	// 引けた結果は 1 時間覚える。
	g.now = func() time.Time { return base.Add(30 * time.Minute) }
	g.Country(context.Background(), "1.0.1.1")
	if loc.calls != 2 {
		t.Fatalf("引けた結果を覚えていません: %d 回", loc.calls)
	}
}

// 要求が途中で切れて引けなかったときは覚えない（接続を切るだけで素通りにできてしまう）。
func TestCanceledLookupIsNotCached(t *testing.T) {
	loc := &countingLocator{unavailable: true}
	g := newGuard(&fakeSource{snap: cnBlock(true)}, &fakeSink{}, loc, false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g.Country(ctx, "1.0.1.1")
	loc.unavailable = false
	if c := g.Country(context.Background(), "1.0.1.1"); c != "CN" || loc.calls != 2 {
		t.Fatalf("切れた要求の失敗を覚えました: country=%q calls=%d", c, loc.calls)
	}
}
