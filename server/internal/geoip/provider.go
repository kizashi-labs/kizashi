package geoip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// IP の位置情報をどこから引くかを 1 か所で決める。
//
// ★**既定では外へ送らない。** 以前は api の警告エンリッチメントが、設定なしで
// 端末の公開 IP を http://ip-api.com へ平文で送っていた（2026-10-28 確認）。
// ip-api.com の無料枠は非商用に限られ、HTTPS も無い。宛先 IP が平文で外へ流れ、
// 応答（国）も途中で書き換えられる —— 国で判定する規則を外から操れる。
// コメントにあった「商用は GEOIP_API_KEY」は、どこにも実装されていなかった。
//
// 選び方（環境変数）:
//
//	GEOIP_CITY_DB=/geoip/dbip-city-lite.mmdb   手元の mmdb（MaxMind GeoLite2 / DB-IP Lite 形式）
//	GEOIP_ASN_DB=/geoip/dbip-asn-lite.mmdb     任意。ISP・組織名
//	GEOIP_PROVIDER=ip-api                      外部の ip-api.com を明示的に使う（平文・非商用。起動時に警告）
//
// どれも無ければ位置情報は引かない（「位置情報なし」を返す）。
const (
	envProvider = "GEOIP_PROVIDER"
	envCityDB   = "GEOIP_CITY_DB"
	envASNDB    = "GEOIP_ASN_DB"
)

// Record は 1 つの IP の位置情報。
//
// Proxy・Hosting は**分からなければ nil**。mmdb は持っていないので、false
// （＝「プロキシではない」）と書くと根拠の無い断定になる。
type Record struct {
	Country     string
	CountryCode string
	Region      string
	City        string
	Timezone    string
	ISP         string
	Org         string
	Lat         float64
	Lon         float64
	Proxy       *bool
	Hosting     *bool
	Source      string // "mmdb" / "ip-api"
}

// Provider は位置情報の引き先。
//
// (nil, nil) は「この IP に位置情報は無い」、(nil, err) は「引けなかった」。
type Provider interface {
	Name() string
	Lookup(ctx context.Context, ip netip.Addr) (*Record, error)
	// Attribution は位置情報を表示する場所に出す帰属表示。要らなければ "".
	// DB-IP Lite（CC BY 4.0）と MaxMind GeoLite2 は表示が条件。
	Attribution() string
}

const (
	attributionDBIP    = "IP Geolocation by DB-IP (https://db-ip.com)"
	attributionGeoLite = "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com"
)

// attributionFor は mmdb の種別・説明から帰属表示を決める。
func attributionFor(databaseType, description string) string {
	t := strings.ToLower(databaseType + " " + description)
	switch {
	case strings.Contains(t, "dbip") || strings.Contains(t, "db-ip"):
		return attributionDBIP
	case strings.Contains(t, "geolite"):
		return attributionGeoLite
	}
	return ""
}

var (
	defaultOnce     sync.Once
	defaultProvider Provider
)

// Default は環境変数から選んだ引き先を返す（1 回だけ決める）。nil は「無効」。
func Default() Provider {
	defaultOnce.Do(func() {
		defaultProvider = fromEnv(os.Getenv)
		if defaultProvider == nil {
			slog.Info("GeoIP は無効です（GEOIP_CITY_DB も GEOIP_PROVIDER も未設定）。IP の位置情報は引きません")
		} else {
			slog.Info("GeoIP の引き先", "provider", defaultProvider.Name())
		}
	})
	return defaultProvider
}

// fromEnv は getenv から引き先を組み立てる。読めない mmdb は警告して無効にする
// （黙って外部へ落とさない）。
func fromEnv(getenv func(string) string) Provider {
	if strings.EqualFold(strings.TrimSpace(getenv(envProvider)), "ip-api") {
		slog.Warn("GeoIP に ip-api.com を使います。**平文の HTTP** で宛先 IP を外部へ送り、" +
			"無料枠は**非商用に限られます**。商用環境では GEOIP_CITY_DB（手元の mmdb）を使ってください")
		return &ipAPIProvider{client: &http.Client{Timeout: 5 * time.Second}}
	}
	city := strings.TrimSpace(getenv(envCityDB))
	if city == "" {
		return nil
	}
	p, err := openMMDB(city, strings.TrimSpace(getenv(envASNDB)))
	if err == nil {
		return p
	}
	slog.Warn("GeoIP の mmdb を開けませんでした。位置情報は引きません", "path", city, "error", err)
	return nil
}

// skipAddr は位置情報を持たないアドレス（引く対象ではない）。
func skipAddr(ip netip.Addr) bool {
	return !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsUnspecified() || ip.IsMulticast()
}

// ─── 手元の mmdb ────────────────────────────────

type mmdbLookuper interface {
	lookupCity(ip netip.Addr) (*cityRecord, bool, error)
	lookupASN(ip netip.Addr) (string, bool, error)
}

type cityRecord struct {
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	Subdivisions []struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"subdivisions"`
	Location struct {
		Latitude  float64 `maxminddb:"latitude"`
		Longitude float64 `maxminddb:"longitude"`
		TimeZone  string  `maxminddb:"time_zone"`
	} `maxminddb:"location"`
}

type asnRecord struct {
	Org string `maxminddb:"autonomous_system_organization"`
}

type mmdbFiles struct {
	city *maxminddb.Reader
	asn  *maxminddb.Reader // nil 可
}

func (m *mmdbFiles) lookupCity(ip netip.Addr) (*cityRecord, bool, error) {
	var rec cityRecord
	res := m.city.Lookup(ip)
	if err := res.Err(); err != nil {
		return nil, false, err
	}
	if !res.Found() {
		return nil, false, nil
	}
	if err := res.Decode(&rec); err != nil {
		return nil, false, err
	}
	return &rec, true, nil
}

func (m *mmdbFiles) lookupASN(ip netip.Addr) (string, bool, error) {
	if m.asn == nil {
		return "", false, nil
	}
	var rec asnRecord
	res := m.asn.Lookup(ip)
	if err := res.Err(); err != nil {
		return "", false, err
	}
	if !res.Found() {
		return "", false, nil
	}
	if err := res.Decode(&rec); err != nil {
		return "", false, err
	}
	return rec.Org, true, nil
}

func (m *mmdbFiles) close() {
	_ = m.city.Close()
	if m.asn != nil {
		_ = m.asn.Close()
	}
}

// mmdbReloadEvery — mmdb のファイルが差し替わったかを見る間隔。
//
// ★**開いた mmdb は、ファイルを置き換えても古いまま読み続ける。** maxminddb は
// ファイルを mmap して持つので、scripts/geoip-fetch.sh が `mv` で新しい版を置いても、
// 開いている側は消えた古い inode を見続ける。DB-IP Lite は毎月更新されるのに、
// api / detection を作り直すまで何か月でも古い位置情報を返していた。
// ここで更新時刻と大きさを見て、変わっていたら開き直す（作り直しは要らない）。
const mmdbReloadEvery = time.Hour

// fileStamp はファイルが差し替わったかを見分ける印（更新時刻と大きさ）。
type fileStamp struct {
	mod  time.Time
	size int64
}

type mmdbProvider struct {
	mu          sync.RWMutex
	db          mmdbLookuper
	attribution string

	// 以下は開き直しのため。cityPath が空（試験で db を直に渡したとき）なら開き直さない。
	cityPath, asnPath string
	stamps            [2]fileStamp
	checkMu           sync.Mutex
	checkedAt         time.Time
	now               func() time.Time
	stat              func(string) (fileStamp, error)
	open              func(cityPath, asnPath string, requireASN bool) (mmdbLookuper, string, error)
}

func openMMDB(cityPath, asnPath string) (*mmdbProvider, error) {
	p := &mmdbProvider{
		cityPath: cityPath, asnPath: asnPath,
		now: time.Now, stat: statFile, open: openMMDBFiles,
	}
	p.stamps = p.stampsNow()
	db, attribution, err := p.open(cityPath, asnPath, false)
	if err != nil {
		return nil, err
	}
	p.db, p.attribution, p.checkedAt = db, attribution, p.now()
	return p, nil
}

// openMMDBFiles は city（必須）と asn（任意）の mmdb を開く。
//
// requireASN は開き直しのとき。起動時は ASN が開けなくても国・都市は引くが、
// 開き直しで ASN だけ開けないのに差し替えると、**動いていた ASN を捨てて**
// ISP・組織名が空になる。そのときは差し替えずに失敗として返す（古い版のまま）。
func openMMDBFiles(cityPath, asnPath string, requireASN bool) (mmdbLookuper, string, error) {
	city, err := maxminddb.Open(cityPath)
	if err != nil {
		return nil, "", err
	}
	files := &mmdbFiles{city: city}
	if asnPath != "" {
		asn, aerr := maxminddb.Open(asnPath)
		switch {
		case aerr == nil:
			files.asn = asn
		case requireASN:
			_ = city.Close()
			return nil, "", fmt.Errorf("ASN mmdb を開けません: %w", aerr)
		default:
			// ISP が空になるだけなので、国・都市は引き続き引く。
			slog.Warn("GeoIP の ASN mmdb を開けませんでした。ISP・組織名は空になります", "path", asnPath, "error", aerr)
		}
	}
	return files, attributionFor(city.Metadata.DatabaseType, city.Metadata.Description["en"]), nil
}

func statFile(path string) (fileStamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{mod: fi.ModTime(), size: fi.Size()}, nil
}

// stampsNow は city・asn の今の印。読めないものはゼロ値（「無い」も 1 つの状態として比べる）。
func (p *mmdbProvider) stampsNow() [2]fileStamp {
	var out [2]fileStamp
	for i, path := range []string{p.cityPath, p.asnPath} {
		if path == "" {
			continue
		}
		if st, err := p.stat(path); err == nil {
			out[i] = st
		}
	}
	return out
}

// reloadIfChanged は mmdbReloadEvery ごとにファイルの印を見て、変わっていれば開き直す。
// 開き直せなければ古い版のまま引き続ける（位置情報を止めない）。
func (p *mmdbProvider) reloadIfChanged() {
	if p.cityPath == "" {
		return
	}
	p.checkMu.Lock()
	defer p.checkMu.Unlock()
	now := p.now()
	if now.Sub(p.checkedAt) < mmdbReloadEvery {
		return
	}
	p.checkedAt = now
	stamps := p.stampsNow()
	if stamps == p.stamps {
		return
	}
	// 印は開けたときだけ進める。開けなければ次の間隔でもう一度試す。
	db, attribution, err := p.open(p.cityPath, p.asnPath, true)
	if err == nil {
		p.swap(db, attribution, stamps)
		return
	}
	slog.Warn("GeoIP の mmdb が差し替わりましたが、開けませんでした。古い版のまま引きます", "path", p.cityPath, "error", err)
}

// swap は開き直した版に差し替え、古い版を閉じる。
func (p *mmdbProvider) swap(db mmdbLookuper, attribution string, stamps [2]fileStamp) {
	p.mu.Lock()
	old := p.db
	p.db, p.attribution, p.stamps = db, attribution, stamps
	p.mu.Unlock()
	// 引いている途中の Lookup は RLock を持っているので、Lock を取れた時点で古い版は誰も使っていない。
	if c, ok := old.(interface{ close() }); ok {
		c.close()
	}
	slog.Info("GeoIP の mmdb を読み直しました", "path", p.cityPath, "modified", stamps[0].mod.UTC().Format(time.RFC3339))
}

func (p *mmdbProvider) Name() string { return "mmdb" }

func (p *mmdbProvider) Attribution() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.attribution
}

func (p *mmdbProvider) Lookup(_ context.Context, ip netip.Addr) (*Record, error) {
	ip = ip.Unmap()
	if skipAddr(ip) {
		return nil, nil
	}
	p.reloadIfChanged()
	p.mu.RLock()
	defer p.mu.RUnlock()
	rec, found, err := p.db.lookupCity(ip)
	if err != nil {
		return nil, fmt.Errorf("geoip: %s を mmdb で引けませんでした: %w", ip, err)
	}
	if !found {
		return nil, nil
	}
	out := &Record{
		Country:     rec.Country.Names["en"],
		CountryCode: rec.Country.ISOCode,
		City:        rec.City.Names["en"],
		Timezone:    rec.Location.TimeZone,
		Lat:         rec.Location.Latitude,
		Lon:         rec.Location.Longitude,
		Source:      "mmdb",
	}
	if len(rec.Subdivisions) > 0 {
		out.Region = rec.Subdivisions[0].Names["en"]
	}
	if org, ok, aerr := p.db.lookupASN(ip); aerr == nil && ok {
		out.ISP, out.Org = org, org
	}
	return out, nil
}

// ─── ip-api.com（明示したときだけ）──────────────────

type ipAPIProvider struct {
	client *http.Client
	base   string // 試験用。空なら http://ip-api.com
}

type ipAPIBody struct {
	Status      string  `json:"status"`
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	Region      string  `json:"regionName"`
	City        string  `json:"city"`
	ISP         string  `json:"isp"`
	Org         string  `json:"org"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Timezone    string  `json:"timezone"`
	Proxy       bool    `json:"proxy"`
	Hosting     bool    `json:"hosting"`
}

func (p *ipAPIProvider) Name() string { return "ip-api" }

func (p *ipAPIProvider) Attribution() string { return "" }

func (p *ipAPIProvider) Lookup(ctx context.Context, ip netip.Addr) (*Record, error) {
	ip = ip.Unmap()
	if skipAddr(ip) {
		return nil, nil
	}
	base := p.base
	if base == "" {
		base = "http://ip-api.com"
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	url := base + "/json/" + ip.String() +
		"?fields=status,country,countryCode,regionName,city,isp,org,lat,lon,timezone,proxy,hosting"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("geoip: %s を引けませんでした: %w", ip, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("geoip: %s の応答が HTTP %d でした", ip, resp.StatusCode)
	}
	var raw ipAPIBody
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("geoip: %s の応答を解釈できませんでした: %w", ip, err)
	}
	if raw.Status != "success" {
		return nil, nil
	}
	proxy, hosting := raw.Proxy, raw.Hosting
	return &Record{
		Country: raw.Country, CountryCode: raw.CountryCode, Region: raw.Region, City: raw.City,
		Timezone: raw.Timezone, ISP: raw.ISP, Org: raw.Org, Lat: raw.Lat, Lon: raw.Lon,
		Proxy: &proxy, Hosting: &hosting, Source: "ip-api",
	}, nil
}

// ErrDisabled は「GeoIP が無効」。呼び出し側が「引けなかった」と区別するために使う。
var ErrDisabled = errors.New("geoip: 無効（GEOIP_CITY_DB も GEOIP_PROVIDER も未設定）")
