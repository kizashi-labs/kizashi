// Package geoip provides IP geolocation. 引き先は provider.go（既定は手元の mmdb、無ければ無効）。
package geoip

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Location holds geo-location data for a single IP.
type Location struct {
	IP          string  `json:"ip"`
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	City        string  `json:"city"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	ISP         string  `json:"isp"`
	IsThreat    bool    `json:"is_threat"`

	// Unavailable は「引けなかった」。CountryCode: "XX" は脅威マップで
	// 読み飛ばされるので、引けなかった IP は地図から消えます。ip-api.com
	// の無料枠は毎分45件なので、混んだ時間帯にはこれが常態になり得ます。
	// 地図は「その国への通信は無い」ように見えます。
	Unavailable       bool   `json:"unavailable,omitempty"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
}

// mapPlacement は、引いた位置を脅威マップでどう扱うかです。
//
// 判定を関数に出しているのは、地図の組み立てが DB を要るループの中にあり、
// 「引けなかった宛先を数える」行を消しても誰も気づかなかったからです。
// 実際に消して確かめました。
type mapPlacement int

const (
	mapPlot       mapPlacement = iota // 地図に載せる
	mapSkip                           // 載せないが、載らないのが正しい（内部・国不明）
	mapUnresolved                     // 引けなかった。載らないが、載らないのは正しくない
)

func classifyForMap(loc *Location) mapPlacement {
	if loc == nil {
		return mapUnresolved
	}
	if loc.Unavailable {
		return mapUnresolved
	}
	if loc.CountryCode == "INT" || loc.CountryCode == "XX" {
		return mapSkip
	}
	return mapPlot
}

func unavailableLocation(ip string, err error) *Location {
	return &Location{
		IP: ip, Country: "Unknown", CountryCode: "XX",
		Unavailable: true, UnavailableReason: err.Error(),
	}
}

// ThreatMapEntry aggregates connection data per country.
type ThreatMapEntry struct {
	CountryCode     string  `json:"country_code"`
	Country         string  `json:"country"`
	Lat             float64 `json:"lat"`
	Lon             float64 `json:"lon"`
	ConnectionCount int     `json:"connection_count"`
	ThreatCount     int     `json:"threat_count"`
}

// ThreatEntry is a single threat IP with geo data.
type ThreatEntry struct {
	IP       string   `json:"ip"`
	Location Location `json:"location"`
	Count    int      `json:"count"`
}

// Locator performs IP-to-location lookups through the configured Provider.
// provider が nil なら GeoIP は無効で、引けなかった扱い（Unavailable）を返す。
type Locator struct {
	provider Provider
}

// NewLocator creates a new Locator.
func NewLocator() *Locator { return &Locator{provider: Default()} }

// Enabled は GeoIP が有効か（引き先があるか）。
func (l *Locator) Enabled() bool { return l != nil && l.provider != nil }

// Attribution は引き先の帰属表示（無ければ ""）。
func (l *Locator) Attribution() string {
	if !l.Enabled() {
		return ""
	}
	return l.provider.Attribution()
}

// NewLocatorWith は引き先を指定して作る（試験用）。
func NewLocatorWith(p Provider) *Locator { return &Locator{provider: p} }

// Lookup returns geo-location for the given IP string.
// Private/loopback IPs return "Internal".
func (l *Locator) Lookup(ip string) *Location {
	return l.LookupCtx(context.Background(), ip)
}

// LookupCtx is context-aware version of Lookup.
func (l *Locator) LookupCtx(ctx context.Context, ip string) *Location {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return &Location{IP: ip, Country: "Unknown", CountryCode: "XX"}
	}

	if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() {
		return &Location{
			IP: ip, Country: "Internal", CountryCode: "INT",
			City: "Private Network", ISP: "Internal",
		}
	}

	if l.provider == nil {
		return unavailableLocation(ip, ErrDisabled)
	}
	// parsed は直前で読めている。変換できなければ無効なアドレスのまま渡し、
	// 引き先が「位置情報なし」と答える（Unknown になる）。
	addr, _ := netip.AddrFromSlice(parsed)
	rec, err := l.provider.Lookup(ctx, addr)
	if err != nil {
		return unavailableLocation(ip, err)
	}
	if rec == nil {
		// 引き先が「この IP は引けない」と答えた場合。引けなかったのとは違います。
		return &Location{IP: ip, Country: "Unknown", CountryCode: "XX"}
	}
	return &Location{
		IP:          ip,
		Country:     rec.Country,
		CountryCode: rec.CountryCode,
		City:        rec.City,
		Latitude:    rec.Lat,
		Longitude:   rec.Lon,
		ISP:         rec.ISP,
		// 分からない（mmdb）は脅威扱いしない。分かっていてプロキシのものだけ。
		IsThreat: rec.Proxy != nil && *rec.Proxy,
	}
}

// GetThreatMapData queries network events and returns aggregated country data.
func (l *Locator) GetThreatMapData(ctx context.Context, pool *pgxpool.Pool, hours int) ([]ThreatMapEntry, error) {
	// events の時刻列は `time` (migration 002 の hypertable パーティションキー)。
	// `created_at` は存在せず、このクエリは毎回
	// `column "created_at" does not exist` で失敗していた。エラーは下で
	// 空スライスに変換されるため、脅威マップは常に「データ無し」に見えていた。
	rows, err := pool.Query(ctx,
		`SELECT raw_data->>'dst_ip' as dst_ip, COUNT(*) as cnt
		 FROM events
		 WHERE time > NOW() - ($1 || ' hours')::INTERVAL
		   AND raw_data->>'dst_ip' IS NOT NULL
		 GROUP BY dst_ip
		 LIMIT 500`,
		strconv.Itoa(hours),
	)
	if err != nil {
		slog.Warn("geoip: threat map query failed", "err", err)
		return nil, err
	}
	defer rows.Close()

	type agg struct {
		entry ThreatMapEntry
	}
	byCountry := make(map[string]*agg)

	// 引けなかった宛先の数。地図から静かに消えると「その国への通信は
	// 無い」と読めるので、消えた件数だけは持ち帰ります。
	unresolved := 0

	for rows.Next() {
		var dstIP string
		var cnt int
		if err := rows.Scan(&dstIP, &cnt); err != nil {
			continue
		}
		loc := l.LookupCtx(ctx, dstIP)
		switch classifyForMap(loc) {
		case mapUnresolved:
			unresolved += cnt
			continue
		case mapSkip:
			continue
		}
		a, ok := byCountry[loc.CountryCode]
		if !ok {
			a = &agg{entry: ThreatMapEntry{
				CountryCode: loc.CountryCode,
				Country:     loc.Country,
				Lat:         loc.Latitude,
				Lon:         loc.Longitude,
			}}
			byCountry[loc.CountryCode] = a
		}
		a.entry.ConnectionCount += cnt
		if loc.IsThreat {
			a.entry.ThreatCount += cnt
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if unresolved > 0 {
		slog.Warn("geoip: 位置を引けなかった宛先を脅威マップから除きました。地図はその分だけ実際より空です",
			"connections", unresolved)
	}

	result := make([]ThreatMapEntry, 0, len(byCountry))
	for _, a := range byCountry {
		result = append(result, a.entry)
	}
	return result, nil
}

// GetTopThreats returns the top 10 threat source IPs with location data.
func (l *Locator) GetTopThreats(ctx context.Context, pool *pgxpool.Pool) ([]ThreatEntry, error) {
	rows, err := pool.Query(ctx,
		// GetThreatMapData と同じく、events の時刻列は `time`。
		`SELECT raw_data->>'src_ip' as src_ip, COUNT(*) as cnt
		 FROM events
		 WHERE time > NOW() - INTERVAL '24 hours'
		   AND raw_data->>'src_ip' IS NOT NULL
		 GROUP BY src_ip
		 ORDER BY cnt DESC
		 LIMIT 10`,
	)
	if err != nil {
		slog.Warn("geoip: top threats query failed", "err", err)
		return nil, err
	}
	defer rows.Close()

	var entries []ThreatEntry
	for rows.Next() {
		var srcIP string
		var cnt int
		if err := rows.Scan(&srcIP, &cnt); err != nil {
			continue
		}
		if !isPublicish(srcIP) {
			continue
		}
		loc := l.LookupCtx(ctx, srcIP)
		entries = append(entries, ThreatEntry{IP: srcIP, Location: *loc, Count: cnt})
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if entries == nil {
		return []ThreatEntry{}, nil
	}
	return entries, nil
}

// isPrivate returns true if the IPv4 address is in a private range.
func isPrivate(v4 net.IP) bool {
	if v4[0] == 10 {
		return true
	}
	if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
		return true
	}
	if v4[0] == 192 && v4[1] == 168 {
		return true
	}
	if v4[0] == 127 {
		return true
	}
	return false
}

func isPublicish(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	v4 := parsed.To4()
	if v4 == nil {
		return true
	}
	return !isPrivate(v4)
}

// lookupFromRawData extracts dst_ip from a JSONB raw_data column value.
func lookupFromRawData(rawData []byte) string {
	var m map[string]interface{}
	if err := json.Unmarshal(rawData, &m); err != nil {
		return ""
	}
	if v, ok := m["dst_ip"].(string); ok {
		return v
	}
	return ""
}

// splitFirst returns the first octet of a dotted-decimal IP string.
func splitFirst(ip string) int {
	parts := strings.SplitN(ip, ".", 2)
	if len(parts) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(parts[0])
	return n
}

// ensure these are used to avoid compiler errors
var _ = lookupFromRawData
var _ = splitFirst
