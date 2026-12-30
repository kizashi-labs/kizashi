// Package detection — IOCMatcher provides real-time indicator-of-compromise matching
// against a memory-cached copy of the ioc_entries table.
//
// Cache is refreshed every 5 minutes from DB; individual entries can be invalidated
// via the RefreshNow() method (called on NATS ioc.invalidate signal).
//
// Matched event types and IOC types:
//
//	network → ip   (destination IP)
//	dns     → domain (query name, suffix match)
//	process → hash  (image SHA-256 or MD5, when agent sends hashes)
//	file    → hash  (file SHA-256 or MD5)
package detection

import (
	"context"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/safego"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/tick"
)

// IOCRecord is the minimal IOC data held in the cache.
type IOCRecord struct {
	ID string
	// TenantID は IOC の持ち主のテナント（ioc_entries.tenant_id、migration 564）。
	// "" は全テナント共有。テナントの IOC はそのテナントの端末の照合にだけ使う。
	TenantID    string
	Type        string // ip | domain | hash | url
	Value       string
	Description string
	Severity    int
	Confidence  int // 0-100。多ソース合意で上昇(feed取込時に集計)。アラートに露出。
	// MatchScope は照合する向き（ioc_entries.match_scope、migration 543）。
	// "source" は送信元の項目だけで照合する。"" と "any" は両方。
	MatchScope string
	// FeedHosts は配布元のホスト名をカンマでつないだもの（ioc_entries.feed_hosts、
	// migration 556）。手入力などで配布元が無ければ空。警告に出どころを残すために
	// 持つ（abuse.ch の条件「一致した 1 件に Source を添える」）。
	//
	// []string ではなく 1 本の文字列なのは、数十万〜百万件を常駐させるから。
	// 読み込み側（cmd/detection の ListActiveIOCs）が同じ値を共有させる。
	FeedHosts string
}

// destinationIPFields は「こちらがつなぎに行った先」を表す項目。
// MatchScope が "source" の IOC はここでは照合しない。
var destinationIPFields = map[string]bool{"dstIp": true, "dst_ip": true, "DestinationIp": true}

// scopeAllows は、その IOC をその項目で照合してよいかを返す。
func scopeAllows(rec *IOCRecord, field string) bool {
	return rec.MatchScope != "source" || !destinationIPFields[field]
}

// IOCMatch is returned when an event field matches a known IOC.
type IOCMatch struct {
	IOC       IOCRecord
	MatchedOn string // field name that triggered the match, e.g. "dstIp"
	Value     string // the actual matched value
}

// IOCLoader abstracts the DB query needed to populate the cache.
type IOCLoader interface {
	ListActiveIOCs(ctx context.Context) ([]IOCRecord, error)
}

// cidrEntry is a network-range IP IOC (value like "185.220.101.0/24"), matched by
// containment rather than exact string equality so the whole known-bad block is covered.
type cidrEntry struct {
	net *net.IPNet
	rec *IOCRecord
}

// IOCMatcher maintains an in-memory cache of active IOCs and evaluates events.
type IOCMatcher struct {
	loader   IOCLoader
	mu       sync.RWMutex
	byType   map[string]map[string]*IOCRecord // type → lowercase(value) → record
	cidrs    []cidrEntry                      // "ip" IOCs expressed as CIDR ranges
	loadedAt time.Time

	// tenants はテナントの IOC（段階 1）。鍵はテナント ID、値は共有と同じ形の組
	// （byType / cidrs だけを使い、loader は持たない）。上の byType / cidrs は共有の組。
	tenants map[string]*IOCMatcher
	// tenantOf は端末のテナントを引く。nil ならテナントの IOC は当てない。
	tenantOf TenantResolver
}

// TenantResolver は端末のテナントを返す（"" は不明・既定）。
type TenantResolver func(ctx context.Context, agentID string) (string, error)

// SetTenantResolver はテナントの IOC を当てるための引き手を設定する。
func (m *IOCMatcher) SetTenantResolver(r TenantResolver) {
	m.mu.Lock()
	m.tenantOf = r
	m.mu.Unlock()
}

func NewIOCMatcher(loader IOCLoader) *IOCMatcher {
	return &IOCMatcher{
		loader: loader,
		byType: make(map[string]map[string]*IOCRecord),
	}
}

// Start loads the initial cache and schedules periodic refreshes.
func (m *IOCMatcher) Start(ctx context.Context) {
	m.refresh(ctx)

	safego.Loop("detection.IOCMatcher.Start", func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				tick.Run(ctx, "ioc_matcher_refresh", m.refresh)
			}
		}
	})
}

// RefreshNow performs an immediate synchronous reload (call after IOC changes).
func (m *IOCMatcher) RefreshNow(ctx context.Context) {
	m.refresh(ctx)
}

func (m *IOCMatcher) refresh(ctx context.Context) {
	entries, err := m.loader.ListActiveIOCs(ctx)
	if err != nil {
		tick.FailComponent(ctx, "ioc_matcher", err, "IOCキャッシュのリフレッシュに失敗しました")
		return
	}

	byType := make(map[string]map[string]*IOCRecord, 4)
	var cidrs []cidrEntry
	tenants := map[string]*IOCMatcher{}
	for i := range entries {
		e := &entries[i]
		if e.TenantID != "" {
			ts := tenants[e.TenantID]
			if ts == nil {
				ts = &IOCMatcher{byType: make(map[string]map[string]*IOCRecord)}
				tenants[e.TenantID] = ts
			}
			ts.add(e)
			continue
		}
		// An "ip" IOC whose value is a CIDR range is matched by containment, not by
		// exact string, so a whole known-bad /24 is covered rather than one address.
		if e.Type == "ip" && strings.Contains(e.Value, "/") {
			if _, ipnet, err := net.ParseCIDR(strings.TrimSpace(e.Value)); err == nil {
				cidrs = append(cidrs, cidrEntry{net: ipnet, rec: e})
				continue
			}
		}
		if byType[e.Type] == nil {
			byType[e.Type] = make(map[string]*IOCRecord)
		}
		byType[e.Type][strings.ToLower(e.Value)] = e
	}

	m.mu.Lock()
	m.byType = byType
	m.cidrs = cidrs
	m.tenants = tenants
	m.loadedAt = time.Now()
	m.mu.Unlock()

	slog.Info("IOCキャッシュをリフレッシュしました", "total", len(entries), "tenants", len(tenants))
}

// add は 1 件を組に入れる（refresh のテナントの組で使う。共有の組と同じ規則）。
func (m *IOCMatcher) add(e *IOCRecord) {
	if e.Type == "ip" && strings.Contains(e.Value, "/") {
		if _, ipnet, err := net.ParseCIDR(strings.TrimSpace(e.Value)); err == nil {
			m.cidrs = append(m.cidrs, cidrEntry{net: ipnet, rec: e})
			return
		}
	}
	if m.byType[e.Type] == nil {
		m.byType[e.Type] = make(map[string]*IOCRecord)
	}
	m.byType[e.Type][strings.ToLower(e.Value)] = e
}

// matchCIDR returns the record for the first CIDR-range IP IOC that contains ipStr, or nil.
// Caller holds the read lock.
func (m *IOCMatcher) matchCIDR(ipStr, field string) *IOCRecord {
	if len(m.cidrs) == 0 {
		return nil
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return nil
	}
	// 向きで照合してよい範囲だけを選ぶ。先に見つかった範囲が向きで外れても、
	// 重なる別の範囲（"any"）で当たるなら当てる。
	for i := range m.cidrs {
		if m.cidrs[i].net.Contains(ip) && scopeAllows(m.cidrs[i].rec, field) {
			return m.cidrs[i].rec
		}
	}
	return nil
}

// CheckEvent inspects a flattened event map for hits against the **shared** IOCs.
// Returns all matches (may be empty). テナントの IOC も当てるには CheckAgentEvent。
func (m *IOCMatcher) CheckEvent(flat map[string]interface{}) []IOCMatch {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.checkLocked(flat, true)
}

// CheckAgentEvent は共有の IOC に加えて、端末のテナントの IOC も当てる（段階 1）。
// テナントの IOC が 1 件も無いうちは端末のテナントを引かない（今までと同じ費用）。
// 引けなければ共有だけ（今までどおり）。
func (m *IOCMatcher) CheckAgentEvent(ctx context.Context, agentID string, flat map[string]interface{}) []IOCMatch {
	m.mu.RLock()
	matches := m.checkLocked(flat, true)
	hasTenants := len(m.tenants) > 0
	resolve := m.tenantOf
	m.mu.RUnlock()
	if !hasTenants || resolve == nil || agentID == "" {
		return matches
	}
	// 引けなければ共有だけで照合を続ける（今までどおり）。引けなかったことは記録する。
	tenant, err := resolve(ctx, agentID)
	if err != nil {
		slog.Warn("IOCMatcher: 端末のテナントを引けません。共有の IOC だけで照合します",
			"agent_id", agentID, "error", err)
	}
	m.mu.RLock()
	ts := m.tenants[tenant]
	m.mu.RUnlock()
	if err == nil && tenant != "" && ts != nil {
		// テナントの組は refresh で作って丸ごと差し替えるだけ（作った後は変えない）ので、
		// 錠は要らない。ハッシュの欠落は共有の側で 1 回だけ数える。
		matches = append(matches, ts.checkLocked(flat, false)...)
	}
	return matches
}

// checkLocked は組 1 つ分の照合。呼び手が読み錠を持つか、組が不変であること。
// countAbsent が false ならハッシュの欠落を数えない（同じイベントを 2 回数えないため）。
func (m *IOCMatcher) checkLocked(flat map[string]interface{}, countAbsent bool) []IOCMatch {
	if len(m.byType) == 0 && len(m.cidrs) == 0 {
		return nil
	}

	var matches []IOCMatch

	// ── IP: network events (exact, then CIDR-range containment) ──
	ips := m.byType["ip"]
	if len(ips) > 0 || len(m.cidrs) > 0 {
		for _, field := range []string{"dstIp", "dst_ip", "DestinationIp", "srcIp", "src_ip"} {
			val, ok := stringVal(flat, field)
			if !ok {
				continue
			}
			// 完全一致が向きで外れたら、CIDR の側（"any" の範囲）も探す。
			if rec, hit := ips[strings.ToLower(val)]; hit && scopeAllows(rec, field) {
				matches = append(matches, IOCMatch{IOC: *rec, MatchedOn: field, Value: val})
				continue
			}
			if rec := m.matchCIDR(val, field); rec != nil {
				matches = append(matches, IOCMatch{IOC: *rec, MatchedOn: field, Value: val})
			}
		}
	}

	// ── Domain: DNS events ────────────────────────────────────
	if domains := m.byType["domain"]; len(domains) > 0 {
		for _, field := range []string{"query", "QueryName", "hostname", "Hostname"} {
			if val, ok := stringVal(flat, field); ok {
				lower := strings.ToLower(strings.TrimSuffix(val, "."))
				// Exact match
				if rec, hit := domains[lower]; hit {
					matches = append(matches, IOCMatch{IOC: *rec, MatchedOn: field, Value: val})
					continue
				}
				// Suffix match: ioc="evil.com" matches "sub.evil.com"
				for domain, rec := range domains {
					if strings.HasSuffix(lower, "."+domain) {
						matches = append(matches, IOCMatch{IOC: *rec, MatchedOn: field, Value: val})
						break
					}
				}
			}
		}
	}

	// ── Hash: process / file events ───────────────────────────
	// 綴りは hashFieldSpellings の 1 か所で持つ（抑制の file_hash と共有）。
	//
	// **「一致しなかった」と「照合するものが無かった」を数え分けます。**
	// ハッシュの無いイベントは、この照合を素通りします —— 既知マルウェア
	// に当たらなかったのと、当てるものが届かなかったのが、どちらも
	// 「一致0件」になります。
	//
	// これは実際に起きていました。エージェントは実行ファイルのハッシュを
	// 計算していましたが、proto に載せていませんでした。受け側
	// (`ingestion.addHashes`) は用意されていて、**届くものが無いまま
	// 動いていました。** 直したので届きますが、届かない端末
	// （読めないファイル、権限不足）は残ります。
	if hashes := m.byType["hash"]; len(hashes) > 0 {
		sawHash := false
		for _, field := range hashFieldSpellings {
			if val, ok := stringVal(flat, field); ok && val != "" {
				sawHash = true
				if rec, hit := hashes[strings.ToLower(val)]; hit {
					matches = append(matches, IOCMatch{IOC: *rec, MatchedOn: field, Value: val})
				}
			}
		}
		if countAbsent && !sawHash && hashableEvent(flat) {
			noteHashAbsent()
		}
	}

	// ── URL: network / HTTP events ────────────────────────────
	if urls := m.byType["url"]; len(urls) > 0 {
		for _, field := range []string{"url", "URL", "requestUrl"} {
			if val, ok := stringVal(flat, field); ok {
				lower := strings.ToLower(val)
				for urlPattern, rec := range urls {
					if strings.Contains(lower, urlPattern) {
						matches = append(matches, IOCMatch{IOC: *rec, MatchedOn: field, Value: val})
						break
					}
				}
			}
		}
	}

	return dedupeIOCMatches(matches)
}

// dedupeIOCMatches は、同じ IOC が同じ観測値に別名の項目で当たった分を 1 件にする。
//
// **イベントの map には同じ値が別名で複数入っている。** Sigma の別名表
// （addPipelineSigmaAliases・EventEnvelope.FlatMap）が `query` に `QueryName`、
// `dst_ip` に `DestinationIp` を足すので、上の照合は 1 つの IOC に 2 回当たる。
// 呼び手は当たり 1 件ごとにアラートを 1 行書くので、**IOC が鳴るたびに同じ
// アラートが 2 行立っていた。**
//
// 実測 (2026-12-07、検証 EC2、180 日): IOC アラート 4,362 件を（端末・題・秒）で
// まとめると 2,147 組で、うち **2,052 組がちょうど 2 件**だった。IOC 統計
// （store.IOCStats / TopHits）も同じだけ水増しされていた。
//
// 残すのは最初に当たった項目（項目の並びは照合の優先順）。観測値が違う当たり
// （送信元と宛先がそれぞれ一覧に載っている等）は別の所見なので畳まない。
func dedupeIOCMatches(ms []IOCMatch) []IOCMatch {
	if len(ms) < 2 {
		return ms
	}
	seen := make(map[string]struct{}, len(ms))
	out := ms[:0]
	for _, m := range ms {
		k := m.IOC.ID + "\x00" + m.IOC.TenantID + "\x00" + m.IOC.Type + "\x00" +
			strings.ToLower(m.IOC.Value) + "\x00" + strings.ToLower(strings.TrimSuffix(m.Value, "."))
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, m)
	}
	return out
}

// CacheSize returns the number of IOCs currently cached (for metrics/health).
func (m *IOCMatcher) CacheSize() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	total := len(m.cidrs)
	for _, m := range m.byType {
		total += len(m)
	}
	for _, ts := range m.tenants {
		total += len(ts.cidrs)
		for _, v := range ts.byType {
			total += len(v)
		}
	}
	return total
}

// LoadedAt returns when the cache was last refreshed.
func (m *IOCMatcher) LoadedAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.loadedAt
}

func stringVal(m map[string]interface{}, key string) (string, bool) {
	v, ok := m[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok && s != ""
}

// noteHashAbsent は差し替え可能です。**検査から数を読むためだけ**に
// 変数にしてあります —— prometheus の testutil を入れると依存が増えるので、
// 数え上げの側を差し替えます。
var noteHashAbsent = func() { metrics.IOCHashAbsent.Inc() }

// hashableEvent reports whether this event is one we would expect a hash on.
//
// **ネットワークイベントにハッシュが無いのは当たり前です。** 数えるのは
// プロセスとファイル —— 実行ファイルがあり、エージェントが実際に
// ハッシュを計算している種類だけです。全部数えると、当たり前の欠落が
// 本物の欠落を埋めます。
func hashableEvent(flat map[string]interface{}) bool {
	t, _ := stringVal(flat, "event_type")
	switch t {
	case "process", "file", "image_load":
		return true
	}
	return false
}
