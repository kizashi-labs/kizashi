package geoblock

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edr-platform/server/internal/geoip"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/tick"
	"github.com/gin-gonic/gin"
)

// DisableEnv は非常口。"1" なら設定に関係なく何も遮断しない。
//
// 運用者が自分を締め出したときに、DB を直に触らずに戻すため。
// `.env` に足して api を作り直せば効く。
const DisableEnv = "EDR_GEOBLOCK_DISABLE"

// CodeBlocked は遮断した応答の `code`。
const CodeBlocked = "geo_blocked"

// ctxChecked は同じ要求を二度判定しないための印（全体の入口と protected の両方に張るため）。
const ctxChecked = "geoblock_checked"

// CountryLocator は IP から国を引く（*geoip.Locator が満たす）。
type CountryLocator interface {
	LookupCtx(ctx context.Context, ip string) *geoip.Location
}

type snapshotSource interface {
	Snapshot(ctx context.Context) (Snapshot, error)
}

type eventSink interface {
	InsertEvent(ctx context.Context, e Event) error
	PruneEvents(ctx context.Context, now time.Time) (int64, error)
}

const (
	snapshotTTL = 15 * time.Second
	countryTTL  = time.Hour
	countryCap  = 50_000
	// 引けなかった国は短くだけ覚える。1 時間覚えると、引き先が戻った後も
	// その IP を「国が分からない＝通す」で 1 時間素通りさせてしまう。
	countryFailTTL = time.Minute
	eventDedup     = time.Minute
	// 重複除けの上限。経路は相手が決める（存在しない `/api/v1/auth/<任意>` でも
	// ここに来る）ので、上限が無いと 1 時間ごとの掃除まで無制限に溜まる。
	recentCap     = 10_000
	eventQueue    = 1024
	pruneInterval = time.Hour
)

type countryEntry struct {
	code string
	at   time.Time
	ttl  time.Duration
}

// Guard は判定と遮断を受け持つ。nil でも使える（何もしない）。
type Guard struct {
	src      snapshotSource
	sink     eventSink
	loc      CountryLocator
	disabled bool
	now      func() time.Time

	mu       sync.Mutex
	snap     Snapshot
	loadedAt time.Time
	loaded   bool

	countries   sync.Map // ip -> countryEntry
	countrySize atomic.Int64
	recentMu    sync.Mutex
	recent      map[string]time.Time // ip|path -> 最後に記録へ渡した時刻

	events  chan Event
	dropped atomic.Int64
}

// New は Guard を作り、記録の書き手と掃除を背景で回す。
func New(store *Store, loc CountryLocator) *Guard {
	g := newGuard(store, store, loc, os.Getenv(DisableEnv) == "1")
	if g.disabled {
		slog.Warn("ジオブロッキングは非常口で止めています。設定に関係なく何も遮断しません", "env", DisableEnv)
	}
	safego.Loop("geoblock.events", g.writeEvents)
	safego.Loop("geoblock.prune", g.pruneLoop)
	return g
}

type staticSource Snapshot

func (s staticSource) Snapshot(context.Context) (Snapshot, error) { return Snapshot(s), nil }

type discardSink struct{}

func (discardSink) InsertEvent(context.Context, Event) error              { return nil }
func (discardSink) PruneEvents(context.Context, time.Time) (int64, error) { return 0, nil }

// NewStatic は決まった設定で判定し、記録を捨てる Guard（DB の要らない試験用）。
func NewStatic(snap Snapshot, loc CountryLocator) *Guard {
	return newGuard(staticSource(snap), discardSink{}, loc, false)
}

// NewDetached は設定も記録先も持たない Guard（国の引き当てと EvaluateWith だけ使う）。
// handler の試験で、締め出しの検査を DB 無しで動かすため。
func NewDetached(loc CountryLocator) *Guard {
	return newGuard(nil, nil, loc, false)
}

func newGuard(src snapshotSource, sink eventSink, loc CountryLocator, disabled bool) *Guard {
	return &Guard{
		src: src, sink: sink, loc: loc, disabled: disabled,
		now:    time.Now,
		events: make(chan Event, eventQueue),
		recent: make(map[string]time.Time),
	}
}

// Disabled は非常口で止めているか。
func (g *Guard) Disabled() bool { return g == nil || g.disabled }

// GeoIPEnabled は国を引けるか（引けなければすべて「国が分からない」で通る）。
func (g *Guard) GeoIPEnabled() bool {
	if g == nil || g.loc == nil {
		return false
	}
	if l, ok := g.loc.(*geoip.Locator); ok {
		return l.Enabled()
	}
	return true
}

// Invalidate は次の判定で設定を読み直させる（保存の直後に呼ぶ）。
func (g *Guard) Invalidate() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.loaded = false
	g.mu.Unlock()
}

// Current は判定に使う設定（最大 15 秒古い）。読めなければ前に読めた値を使い、
// 一度も読めていなければ「無効」を返す（分からなければ通す）。
func (g *Guard) Current(ctx context.Context) Snapshot {
	if g == nil || g.src == nil {
		return Snapshot{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.loaded && g.now().Sub(g.loadedAt) < snapshotTTL {
		return g.snap
	}
	snap, err := g.src.Snapshot(ctx)
	if err != nil {
		slog.Warn("ジオブロッキングの設定を読めません。前に読めた設定で判定します", "error", err)
		// 失敗を毎回 DB に打たないよう、読めた扱いにして TTL を待つ。
		g.loadedAt = g.now()
		g.loaded = true
		return g.snap
	}
	g.snap = snap
	g.loadedAt = g.now()
	g.loaded = true
	return snap
}

// Country は ip の国コード（分からなければ "XX" か "INT"）。引けたら 1 時間、
// 引けなかったら 1 分だけ覚える。要求が途中で切れた（ctx が終わった）ときは覚えない
// —— 相手が接続を切るだけで、その IP の判定を素通りにできてしまうので。
func (g *Guard) Country(ctx context.Context, ip string) string {
	if g == nil || g.loc == nil {
		return "XX"
	}
	now := g.now()
	if v, ok := g.countries.Load(ip); ok {
		e := v.(countryEntry)
		if now.Sub(e.at) < e.ttl {
			return e.code
		}
	}
	loc := g.loc.LookupCtx(ctx, ip)
	code, ttl := "XX", countryFailTTL
	if loc != nil && !loc.Unavailable {
		code, ttl = strings.ToUpper(loc.CountryCode), countryTTL
	} else if ctx.Err() != nil {
		return code
	}
	if g.countrySize.Load() >= countryCap {
		// 上限に来たら丸ごと捨てる（総当たりの IP を無制限に覚えない）。
		g.countries.Range(func(k, _ any) bool { g.countries.Delete(k); return true })
		g.countrySize.Store(0)
	}
	if _, loaded := g.countries.Swap(ip, countryEntry{code: code, at: now, ttl: ttl}); !loaded {
		g.countrySize.Add(1)
	}
	return code
}

// Evaluate は ip を今の設定で判定する。
func (g *Guard) Evaluate(ctx context.Context, ip string) Verdict {
	if g.Disabled() {
		return Verdict{Reason: "非常口で止めています"}
	}
	snap := g.Current(ctx)
	if !snap.Config.Enabled {
		return Verdict{}
	}
	return g.EvaluateWith(ctx, snap, ip)
}

// EvaluateWith は ip を snap で判定する（保存する前の締め出しの検査に使う）。
func (g *Guard) EvaluateWith(ctx context.Context, snap Snapshot, ip string) Verdict {
	addr, _ := netip.ParseAddr(ip)
	country := "XX"
	if snap.Config.Enabled {
		country = g.Country(ctx, ip)
	}
	now := time.Now()
	if g != nil {
		now = g.now()
	}
	return snap.Decide(addr, country, now)
}

// Middleware は掛けた経路すべてを判定する。
func (g *Guard) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) { g.handle(c) }
}

// PrefixMiddleware は path が prefixes のどれかで始まる要求だけを判定する。
// 全体の入口に置き、グループに入っていない利用者の経路（`/api/v1/auth/oidc/*` など）を拾う。
func (g *Guard) PrefixMiddleware(prefixes ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		p := c.Request.URL.Path
		for _, pre := range prefixes {
			if strings.HasPrefix(p, pre) {
				g.handle(c)
				return
			}
		}
		c.Next()
	}
}

func (g *Guard) handle(c *gin.Context) {
	if g == nil || c.GetBool(ctxChecked) {
		c.Next()
		return
	}
	c.Set(ctxChecked, true)
	ip := c.ClientIP()
	v := g.Evaluate(c.Request.Context(), ip)
	if !v.Match {
		c.Next()
		return
	}
	g.record(Event{
		OccurredAt:  g.now().UTC(),
		IP:          ip,
		CountryCode: v.Country,
		Path:        truncate(c.Request.URL.Path, 512),
		UserAgent:   truncate(c.Request.UserAgent(), 512),
		Enforced:    v.Block,
		Reason:      v.Reason,
	})
	if !v.Block {
		c.Next()
		return
	}
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"error":   "この接続元（" + v.Country + "）からのアクセスは許可されていません",
		"code":    CodeBlocked,
		"country": v.Country,
	})
}

// record は記録を背景の書き手へ渡す。同じ IP・同じ経路は 1 分に 1 件まで。
// 待ち行列が溢れたら捨てる（総当たりで要求の経路を詰まらせない）。
func (g *Guard) record(e Event) {
	key := e.IP + "|" + e.Path
	now := g.now()
	g.recentMu.Lock()
	if t, ok := g.recent[key]; ok && now.Sub(t) < eventDedup {
		g.recentMu.Unlock()
		return
	}
	if len(g.recent) >= recentCap {
		// まず期限の過ぎたものを捨て、それでも満杯なら丸ごと捨てる
		// （重複除けが効かなくなるだけで、記録の待ち行列は別に上限がある）。
		g.pruneRecentLocked(now)
		if len(g.recent) >= recentCap {
			clear(g.recent)
		}
	}
	g.recent[key] = now
	g.recentMu.Unlock()
	select {
	case g.events <- e:
	default:
		if g.dropped.Add(1)%100 == 1 {
			slog.Warn("ジオブロッキングの記録の待ち行列が溢れたので捨てました", "dropped_total", g.dropped.Load())
		}
	}
}

func (g *Guard) writeEvents() {
	for e := range g.events {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := g.sink.InsertEvent(ctx, e); err != nil {
			slog.Warn("ジオブロッキングの記録を書けません", "error", err)
		}
		cancel()
	}
}

// pruneName は掃除の周期ワーカーの名前（edr_scheduler_* の name）。
const pruneName = "geoblock_prune"

func (g *Guard) pruneLoop() {
	tick.Register(pruneName, pruneInterval)
	t := time.NewTicker(pruneInterval)
	defer t.Stop()
	for range t.C {
		tick.Run(context.Background(), pruneName, g.sweep)
	}
}

// sweep は古い記録と、覚えておく必要の無くなった重複除けを捨てる。
func (g *Guard) sweep(parent context.Context) {
	now := g.now()
	g.recentMu.Lock()
	g.pruneRecentLocked(now)
	g.recentMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	if n, err := g.sink.PruneEvents(ctx, now); err != nil {
		tick.FailComponent(ctx, pruneName, err, "ジオブロッキングの古い記録を消せません")
	} else if n > 0 {
		slog.Info("ジオブロッキングの古い記録を消しました", "rows", n)
	}
}

// pruneRecentLocked は重複除けから期限の過ぎたものを捨てる。recentMu を持って呼ぶ。
func (g *Guard) pruneRecentLocked(now time.Time) {
	for k, t := range g.recent {
		if now.Sub(t) >= eventDedup {
			delete(g.recent, k)
		}
	}
}

func truncate(s string, n int) string {
	// NUL は TEXT に入らない（User-Agent は相手が決める）。
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) <= n {
		return s
	}
	// 文字の途中で切ると TEXT に入らない（不正な UTF-8）。
	return strings.ToValidUTF8(s[:n], "")
}
