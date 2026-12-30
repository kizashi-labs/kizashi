package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/collector"
)

func TestOwnServerDNSDropsOnlyTheAgentsOwnLookups(t *testing.T) {
	const self = 4242
	// 検証 EC2 の実際の設定値の形（server.url）。
	f := newOwnServerDNS("https://203-0-113-10.nip.io", self)

	cases := []struct {
		name  string
		pid   uint32
		query string
		drop  bool
	}{
		// 2026-11-24 に Sigma の Wildcard DNS で鳴っていた 2 つの名前（process=edr-agent.exe）
		{"本体が接続先を引く", self, "203-0-113-10.nip.io", true},
		{"本体が gRPC のサービス設定を引く", self, "_grpc_config.203-0-113-10.nip.io", true},
		{"大文字・末尾のドット", self, "203-0-113-10.NIP.IO.", true},

		// ★本物の C2 が同じ nip.io を使う形は送る
		{"別のプロセスが同じ名前を引く（騙り）", 1234, "203-0-113-10.nip.io", false},
		{"別のプロセスが _grpc_config を引く", 1234, "_grpc_config.203-0-113-10.nip.io", false},
		{"本体が別の nip.io を引く", self, "10-0-0-1.nip.io", false},
		{"本体が接続先の子ドメインを引く（接尾辞では一致させない）", self, "evil.203-0-113-10.nip.io", false},
		{"本体が親ドメインを引く", self, "nip.io", false},
		{"PID 不明（0）", 0, "203-0-113-10.nip.io", false},
	}
	for _, c := range cases {
		evt := &collector.DNSEvent{PID: c.pid, Query: c.query}
		if got := f.drop(evt); got != c.drop {
			t.Errorf("%s: drop(pid=%d, %q) = %v, want %v", c.name, c.pid, c.query, got, c.drop)
		}
	}
}

func TestOwnServerDNSWithoutAName(t *testing.T) {
	for _, u := range []string{"", "https://203.0.113.10", "https://203.0.113.10:8443/x", "https://[::1]:443", "://"} {
		f := newOwnServerDNS(u, 1)
		if f.drop(&collector.DNSEvent{PID: 1, Query: "203.0.113.10"}) ||
			f.drop(&collector.DNSEvent{PID: 1, Query: "_grpc_config."}) {
			t.Errorf("server.url=%q で何かを落とした（名前を持たない接続先は何も落とさない）", u)
		}
	}
	// スキームの無い古い設定・ポート付きでも名前を取り出す。
	for _, u := range []string{"edr.example.com", "edr.example.com:8443", "https://EDR.example.com:443/api"} {
		f := newOwnServerDNS(u, 7)
		if !f.drop(&collector.DNSEvent{PID: 7, Query: "edr.example.com"}) {
			t.Errorf("server.url=%q の名前を落とせていない", u)
		}
	}
	var nilF *ownServerDNS
	if nilF.drop(&collector.DNSEvent{PID: 1, Query: "x"}) {
		t.Error("nil で落とした")
	}
	if newOwnServerDNS("https://edr.example.com", 0).drop(&collector.DNSEvent{PID: 0, Query: "edr.example.com"}) {
		t.Error("自分の PID が分からないのに落とした")
	}
}

// 1.4.52 を入れた後も ENDPOINT-01 から届き、Wildcard DNS を鳴らした実イベントの形
// （2026-11-30 15:38Z・20:11Z、12-01 06:19:04Z。検証 EC2 の events から写した）。
// Windows の生ソケット経路は PID を持たず、ETW と突き合わなかった分がこの形で出る。
const pidlessGRPCConfigEvent = `{"pid":0,"process_name":"","query":"_grpc_config.203-0-113-10.nip.io","query_type":"TXT"}`

func TestOwnServerDNSDropsThePidlessGRPCConfigTXT(t *testing.T) {
	var raw struct {
		PID         uint32 `json:"pid"`
		ProcessName string `json:"process_name"`
		Query       string `json:"query"`
		QueryType   string `json:"query_type"`
	}
	if err := json.Unmarshal([]byte(pidlessGRPCConfigEvent), &raw); err != nil {
		t.Fatal(err)
	}
	f := newOwnServerDNS("https://203-0-113-10.nip.io", 4242)
	evt := &collector.DNSEvent{PID: raw.PID, ProcessName: raw.ProcessName, Query: raw.Query, QueryType: raw.QueryType}
	if !f.drop(evt) {
		t.Fatalf("実イベント %s を送っています。サーバを入れ替えるたびに Wildcard DNS が鳴ります", pidlessGRPCConfigEvent)
	}

	cases := []struct {
		name string
		evt  collector.DNSEvent
		drop bool
	}{
		{"大文字・末尾のドット・種別の小文字", collector.DNSEvent{Query: "_GRPC_CONFIG.203-0-113-10.nip.io.", QueryType: "txt"}, true},

		// ★PID 0 で落とすのは `_grpc_config.<接続先>` の TXT ちょうどだけ
		{"PID 0 の接続先の A（騙り・横取りでも引かれる名前）", collector.DNSEvent{Query: "203-0-113-10.nip.io", QueryType: "A"}, false},
		{"PID 0 の接続先の AAAA", collector.DNSEvent{Query: "203-0-113-10.nip.io", QueryType: "AAAA"}, false},
		{"PID 0 の接続先の TXT（_grpc_config. 無し）", collector.DNSEvent{Query: "203-0-113-10.nip.io", QueryType: "TXT"}, false},
		{"PID 0 の _grpc_config を A で", collector.DNSEvent{Query: "_grpc_config.203-0-113-10.nip.io", QueryType: "A"}, false},
		{"PID 0 の _grpc_config、種別不明", collector.DNSEvent{Query: "_grpc_config.203-0-113-10.nip.io"}, false},
		{"PID 0 の別の nip.io の _grpc_config", collector.DNSEvent{Query: "_grpc_config.10-0-0-1.nip.io", QueryType: "TXT"}, false},
		{"PID 0 の _grpc_config の子ドメイン（データを載せる形）", collector.DNSEvent{Query: "aGVsbG8._grpc_config.203-0-113-10.nip.io", QueryType: "TXT"}, false},
		{"PID 0 の接続先の子ドメインの TXT", collector.DNSEvent{Query: "x.203-0-113-10.nip.io", QueryType: "TXT"}, false},

		// PID が付いていれば従来どおり PID で決める
		{"別のプロセスが _grpc_config の TXT を引く", collector.DNSEvent{PID: 1234, ProcessName: "evil.exe", Query: "_grpc_config.203-0-113-10.nip.io", QueryType: "TXT"}, false},
		{"本体が _grpc_config の TXT を引く", collector.DNSEvent{PID: 4242, Query: "_grpc_config.203-0-113-10.nip.io", QueryType: "TXT"}, true},
	}
	for _, c := range cases {
		e := c.evt
		if got := f.drop(&e); got != c.drop {
			t.Errorf("%s: drop(pid=%d, %q, %q) = %v, want %v", c.name, e.PID, e.Query, e.QueryType, got, c.drop)
		}
	}

	// 名前を持たない接続先（IP 直書き）では、PID 0 でも何も落とさない。
	for _, u := range []string{"https://203.0.113.10", ""} {
		g := newOwnServerDNS(u, 4242)
		for _, q := range []string{"_grpc_config.203.0.113.10", "_grpc_config.", "_grpc_config"} {
			if g.drop(&collector.DNSEvent{Query: q, QueryType: "TXT"}) {
				t.Errorf("server.url=%q で PID 0 の %q を落とした", u, q)
			}
		}
	}
}

// 照合表を作っても、集約ループの DNS の受信箇所で使っていなければ何も落ちない。
// ループは十数本のチャネルの select で差し込む継ぎ目が無いので、構造で確かめる
// （parent_wiring_test.go と同じ作法）。
func TestTheBatchingLoopDropsOwnServerDNS(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	src := stripComments(string(b))
	if !regexp.MustCompile(`newOwnServerDNS\(cfg\.Server\.URL, uint32\(os\.Getpid\(\)\)\)`).MatchString(src) {
		t.Fatal("集約ループで newOwnServerDNS を server.url と自分の PID から作っていません")
	}
	i := strings.Index(src, "case evt := <-dnsChan:")
	if i < 0 {
		t.Fatal("DNS イベントの受信箇所が見つかりません")
	}
	branch := src[i+len("case evt := <-dnsChan:"):]
	if j := strings.Index(branch, "case evt := <-"); j > 0 {
		branch = branch[:j]
	}
	d := strings.Index(branch, "ownDNS.drop(&evt)")
	a := strings.Index(branch, "current.dns = append(current.dns, evt)")
	if d < 0 || a < 0 || d > a {
		t.Error("DNS の受信箇所で、バッチに積む前に ownDNS.drop を見ていません。" +
			"エージェントが自分の接続先を引くたびに Wildcard DNS の検知が鳴ります")
	}
}

// 2026-12-01、Linux の ip-10-0-0-11 から edr-agent 自身の PID で届き続けていた形。
// glibc のリゾルバが `/etc/resolv.conf` の search を付けて引き直した名前である。
const searchSuffixedGRPCConfig = "_grpc_config.203-0-113-10.nip.io.ap-northeast-1.compute.internal"

// EC2（Amazon Linux / RHEL）の既定の resolv.conf の形。
const ec2ResolvConf = `# Generated by NetworkManager
search ap-northeast-1.compute.internal
nameserver 10.0.0.2
`

func writeResolvConf(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOwnServerDNSDropsTheSearchDomainVariant(t *testing.T) {
	const self = 4242
	search := readResolvSearch(writeResolvConf(t, ec2ResolvConf))
	f := newOwnServerDNSWithSearch("https://203-0-113-10.nip.io", self, search)

	cases := []struct {
		name string
		evt  collector.DNSEvent
		drop bool
	}{
		{"本体が検索ドメイン付きの _grpc_config を引く（実測の形）", collector.DNSEvent{PID: self, Query: searchSuffixedGRPCConfig, QueryType: "TXT"}, true},
		{"本体が検索ドメイン付きの接続先を引く", collector.DNSEvent{PID: self, Query: "203-0-113-10.nip.io.ap-northeast-1.compute.internal", QueryType: "A"}, true},
		{"PID 0 の検索ドメイン付き _grpc_config の TXT", collector.DNSEvent{Query: strings.ToUpper(searchSuffixedGRPCConfig) + ".", QueryType: "TXT"}, true},
		// 従来の名前は変わらず落ちる
		{"本体が接続先を引く", collector.DNSEvent{PID: self, Query: "203-0-113-10.nip.io"}, true},

		// ★足したのは完全一致の名前だけ
		{"本体が接続先の子ドメインを引く", collector.DNSEvent{PID: self, Query: "evil.203-0-113-10.nip.io"}, false},
		{"本体が子ドメインに検索ドメインを付けた形", collector.DNSEvent{PID: self, Query: "evil.203-0-113-10.nip.io.ap-northeast-1.compute.internal"}, false},
		{"本体が別のホストに検索ドメインを付けた形", collector.DNSEvent{PID: self, Query: "10-0-0-1.nip.io.ap-northeast-1.compute.internal"}, false},
		{"本体が別のホストの _grpc_config に検索ドメインを付けた形", collector.DNSEvent{PID: self, Query: "_grpc_config.10-0-0-1.nip.io.ap-northeast-1.compute.internal", QueryType: "TXT"}, false},
		{"本体が検索ドメイン単体を引く", collector.DNSEvent{PID: self, Query: "ap-northeast-1.compute.internal"}, false},
		{"本体が検索ドメインの別ホストを引く", collector.DNSEvent{PID: self, Query: "ip-10-0-0-11.ap-northeast-1.compute.internal"}, false},
		// PID の規則は変えない
		{"別のプロセスが検索ドメイン付き _grpc_config を引く", collector.DNSEvent{PID: 1234, Query: searchSuffixedGRPCConfig, QueryType: "TXT"}, false},
		{"PID 0 の検索ドメイン付き接続先の A", collector.DNSEvent{Query: "203-0-113-10.nip.io.ap-northeast-1.compute.internal", QueryType: "A"}, false},
		{"PID 0 の検索ドメイン付き _grpc_config を A で", collector.DNSEvent{Query: searchSuffixedGRPCConfig, QueryType: "A"}, false},
	}
	for _, c := range cases {
		e := c.evt
		if got := f.drop(&e); got != c.drop {
			t.Errorf("%s: drop(pid=%d, %q, %q) = %v, want %v", c.name, e.PID, e.Query, e.QueryType, got, c.drop)
		}
	}
}

// resolv.conf が無い・search 行が無いときは、検索ドメインを足す前と同じ挙動。
func TestOwnServerDNSWithoutSearchDomainsIsUnchanged(t *testing.T) {
	const self = 4242
	for name, path := range map[string]string{
		"ファイルが無い":     filepath.Join(t.TempDir(), "missing"),
		"search 行が無い": writeResolvConf(t, "nameserver 10.0.0.2\noptions ndots:1\n"),
		"ルートだけ":       writeResolvConf(t, "search .\n"),
		"注釈の search":  writeResolvConf(t, "# search ap-northeast-1.compute.internal\nnameserver 10.0.0.2\n"),
	} {
		search := readResolvSearch(path)
		if len(search) != 0 {
			t.Errorf("%s: 検索ドメイン %q を読んだ", name, search)
		}
		f := newOwnServerDNSWithSearch("https://203-0-113-10.nip.io", self, search)
		if f.drop(&collector.DNSEvent{PID: self, Query: searchSuffixedGRPCConfig, QueryType: "TXT"}) {
			t.Errorf("%s: 検索ドメインが無いのに付けた形を落とした", name)
		}
		if !f.drop(&collector.DNSEvent{PID: self, Query: "_grpc_config.203-0-113-10.nip.io", QueryType: "TXT"}) ||
			!f.drop(&collector.DNSEvent{Query: "_grpc_config.203-0-113-10.nip.io", QueryType: "TXT"}) {
			t.Errorf("%s: 従来の名前を落とせていない", name)
		}
		if len(f.names) != 2 || len(f.grpcConfig) != 1 {
			t.Errorf("%s: 照合表が従来と違う: names=%v grpcConfig=%v", name, f.names, f.grpcConfig)
		}
	}
}

func TestParseResolvSearch(t *testing.T) {
	cases := []struct {
		body string
		want []string
	}{
		{ec2ResolvConf, []string{"ap-northeast-1.compute.internal"}},
		{"search a.example. B.example\n", []string{"a.example", "b.example"}},
		{"domain corp.example\n", []string{"corp.example"}},
		// glibc と同じく、最後に現れた search / domain が効く
		{"domain corp.example\nsearch a.example b.example\n", []string{"a.example", "b.example"}},
		{"search a.example\ndomain corp.example\n", []string{"corp.example"}},
		{"search\n", nil},
		{"", nil},
	}
	for _, c := range cases {
		got := parseResolvSearch(strings.NewReader(c.body))
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("parseResolvSearch(%q) = %q, want %q", c.body, got, c.want)
		}
	}
}
