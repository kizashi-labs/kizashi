package geoip

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ─── 引き先の選び方 ─────────────────────────────

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestFromEnv_DefaultIsDisabled(t *testing.T) {
	// 何も設定しなければ外へは送らない（以前は設定なしで ip-api.com を平文で呼んでいた）。
	if p := fromEnv(envOf(nil)); p != nil {
		t.Fatalf("設定なしで引き先が選ばれた: %s", p.Name())
	}
}

func TestFromEnv_IPAPIOnlyWhenExplicit(t *testing.T) {
	p := fromEnv(envOf(map[string]string{envProvider: "ip-api"}))
	if p == nil || p.Name() != "ip-api" {
		t.Fatalf("GEOIP_PROVIDER=ip-api で ip-api が選ばれない: %v", p)
	}
}

func TestFromEnv_UnreadableMMDBIsDisabledNotFallback(t *testing.T) {
	// 読めない mmdb を黙って外部へ落とさない。
	p := fromEnv(envOf(map[string]string{envCityDB: filepath.Join(t.TempDir(), "missing.mmdb")}))
	if p != nil {
		t.Fatalf("読めない mmdb で引き先が選ばれた: %s", p.Name())
	}
}

// ─── mmdb の写し方 ─────────────────────────────

type fakeMMDB struct {
	city    *cityRecord
	asn     string
	err     error
	queried []netip.Addr
}

func (f *fakeMMDB) lookupCity(ip netip.Addr) (*cityRecord, bool, error) {
	f.queried = append(f.queried, ip)
	if f.err != nil {
		return nil, false, f.err
	}
	return f.city, f.city != nil, nil
}

func (f *fakeMMDB) lookupASN(netip.Addr) (string, bool, error) {
	return f.asn, f.asn != "", nil
}

func tokyo() *cityRecord {
	var r cityRecord
	r.Country.ISOCode = "JP"
	r.Country.Names = map[string]string{"en": "Japan"}
	r.City.Names = map[string]string{"en": "Tokyo"}
	r.Subdivisions = append(r.Subdivisions, struct {
		Names map[string]string `maxminddb:"names"`
	}{Names: map[string]string{"en": "Tokyo"}})
	r.Location.Latitude, r.Location.Longitude, r.Location.TimeZone = 35.68, 139.69, "Asia/Tokyo"
	return &r
}

func TestMMDBProvider_MapsRecordAndLeavesProxyUnknown(t *testing.T) {
	f := &fakeMMDB{city: tokyo(), asn: "Example ISP"}
	p := &mmdbProvider{db: f}
	rec, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.9"))
	if err != nil || rec == nil {
		t.Fatalf("Lookup: %v %v", rec, err)
	}
	if rec.CountryCode != "JP" || rec.Country != "Japan" || rec.City != "Tokyo" || rec.Region != "Tokyo" ||
		rec.Timezone != "Asia/Tokyo" || rec.ISP != "Example ISP" || rec.Source != "mmdb" {
		t.Errorf("写し間違い: %+v", rec)
	}
	if rec.Proxy != nil || rec.Hosting != nil {
		t.Errorf("mmdb は知らないのにプロキシ・ホスティングを断定した: proxy=%v hosting=%v", rec.Proxy, rec.Hosting)
	}
}

func TestMMDBProvider_SkipsPrivateAndReportsErrors(t *testing.T) {
	f := &fakeMMDB{city: tokyo()}
	p := &mmdbProvider{db: f}
	for _, ip := range []string{"10.0.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254", "::1", "::ffff:10.0.0.1"} {
		if rec, err := p.Lookup(context.Background(), netip.MustParseAddr(ip)); rec != nil || err != nil {
			t.Errorf("%s: 位置情報を持たないアドレスを引いた: %v %v", ip, rec, err)
		}
	}
	if len(f.queried) != 0 {
		t.Errorf("プライベートを mmdb に問い合わせた: %v", f.queried)
	}
	f.err = errors.New("corrupt")
	if _, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.9")); err == nil {
		t.Error("mmdb の読み取り失敗を「位置情報なし」と同じに返した")
	}
	f.err, f.city = nil, nil
	if rec, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.9")); rec != nil || err != nil {
		t.Errorf("載っていない IP: %v %v", rec, err)
	}
}

// ─── ip-api（明示したときだけ）─────────────────────

func TestIPAPIProvider_MapsAndKnowsProxy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/json/198.51.100.7") {
			t.Errorf("問い合わせ先: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"status":"success","country":"Japan","countryCode":"JP","regionName":"Tokyo","city":"Tokyo","isp":"X","org":"Y","lat":1,"lon":2,"timezone":"Asia/Tokyo","proxy":true,"hosting":false}`))
	}))
	defer srv.Close()
	p := &ipAPIProvider{client: srv.Client(), base: srv.URL}
	rec, err := p.Lookup(context.Background(), netip.MustParseAddr("198.51.100.7"))
	if err != nil || rec == nil {
		t.Fatalf("Lookup: %v %v", rec, err)
	}
	if rec.Proxy == nil || !*rec.Proxy || rec.Hosting == nil || *rec.Hosting {
		t.Errorf("ip-api の proxy/hosting を写していない: %+v", rec)
	}
}

// ─── Locator（脅威マップ・detection）───────────────

type fixedProvider struct{ rec *Record }

func (f fixedProvider) Name() string        { return "fixed" }
func (f fixedProvider) Attribution() string { return "" }
func (f fixedProvider) Lookup(context.Context, netip.Addr) (*Record, error) {
	return f.rec, nil
}

func TestLocator_DisabledIsUnavailableNotUnknown(t *testing.T) {
	loc := NewLocatorWith(nil).Lookup("8.8.8.8")
	if !loc.Unavailable || !strings.Contains(loc.UnavailableReason, "無効") {
		t.Errorf("無効なのに「引けなかった」と言わない: %+v", loc)
	}
	if classifyForMap(loc) != mapUnresolved {
		t.Error("無効のときの宛先を、地図が「載らないのが正しい」と扱う")
	}
}

func TestLocator_UsesProvider(t *testing.T) {
	loc := NewLocatorWith(fixedProvider{rec: &Record{Country: "United States", CountryCode: "US", City: "X", Lat: 1, Lon: 2}}).Lookup("8.8.8.8")
	if loc.CountryCode != "US" || loc.IP != "8.8.8.8" || loc.IsThreat {
		t.Errorf("引き先の結果を写していない: %+v", loc)
	}
}

// ─── 平文で外へ送る経路を増やさない ─────────────────

// ip-api.com を呼ぶのは provider.go だけ。以前は 2 か所（handlers と geoip）に別々の
// 実装があり、片方は設定なしで動いていた。
func TestOnlyProviderTalksToIPAPI(t *testing.T) {
	root := filepath.Join("..", "..")
	var offenders []string
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(path) //nolint:gosec // repo-relative walk
		if rerr != nil {
			return nil
		}
		if strings.Contains(string(b), "http://ip-api.com") && filepath.Base(path) != "provider.go" {
			offenders = append(offenders, path)
		}
		return nil
	})
	if len(offenders) > 0 {
		t.Errorf("provider.go 以外が ip-api.com を直接呼んでいる: %v", offenders)
	}
}

func TestAttributionFor(t *testing.T) {
	cases := map[[2]string]string{
		{"DBIP-City-Lite", "dbip-city-lite-2026-10"}: attributionDBIP,
		{"GeoLite2-City", "GeoLite2 City database"}:  attributionGeoLite,
		{"GeoIP2-City", "GeoIP2 City database"}:      "",
		{"", ""}:                                     "",
	}
	for in, want := range cases {
		if got := attributionFor(in[0], in[1]); got != want {
			t.Errorf("attributionFor(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

// mmdb を置き換えたら、作り直さずに新しい版を引く（geoip-fetch.sh は毎月 mv で置き換える）。
func TestMMDBProvider_ReloadsWhenTheFileIsReplaced(t *testing.T) {
	now := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	stamp := fileStamp{mod: now.Add(-24 * time.Hour), size: 100}
	oldDB := &fakeMMDB{city: tokyo()}
	newRec := tokyo()
	newRec.City.Names = map[string]string{"en": "Osaka"}
	newDB := &fakeMMDB{city: newRec}
	opens := 0
	openErr := error(nil)
	p := &mmdbProvider{
		db: oldDB, cityPath: "/geoip/city.mmdb", stamps: [2]fileStamp{stamp}, checkedAt: now,
		now:  func() time.Time { return now },
		stat: func(string) (fileStamp, error) { return stamp, nil },
		open: func(_, _ string, requireASN bool) (mmdbLookuper, string, error) {
			if !requireASN {
				t.Error("開き直しで ASN が開けなくても差し替える呼び方をした")
			}
			opens++
			return newDB, attributionDBIP, openErr
		},
	}
	city := func() string {
		t.Helper()
		rec, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.9"))
		if err != nil || rec == nil {
			t.Fatalf("Lookup: %v %v", rec, err)
		}
		return rec.City
	}

	// 置き換わっても、見に行く間隔の内は見ない（毎回 stat しない）。
	stamp = fileStamp{mod: now, size: 200}
	if got := city(); got != "Tokyo" || opens != 0 {
		t.Fatalf("間隔の内で開き直した: city=%s opens=%d", got, opens)
	}
	// 間隔を過ぎたら、印が変わっているので開き直す。
	now = now.Add(mmdbReloadEvery + time.Minute)
	if got := city(); got != "Osaka" || opens != 1 {
		t.Fatalf("置き換えた mmdb を読み直さない: city=%s opens=%d", got, opens)
	}
	if p.Attribution() != attributionDBIP {
		t.Errorf("帰属表示が新しい版に揃っていない: %q", p.Attribution())
	}
	// 印が変わらなければ開き直さない。
	now = now.Add(mmdbReloadEvery + time.Minute)
	city()
	if opens != 1 {
		t.Errorf("変わっていないのに開き直した: opens=%d", opens)
	}
	// 新しい版が開けなければ、古い版のまま引き続ける（位置情報を止めない）。
	stamp = fileStamp{mod: now, size: 300}
	openErr = errors.New("truncated")
	now = now.Add(mmdbReloadEvery + time.Minute)
	if got := city(); got != "Osaka" || opens != 2 {
		t.Errorf("開けない版で位置情報を止めた／試さなかった: city=%s opens=%d", got, opens)
	}
}
