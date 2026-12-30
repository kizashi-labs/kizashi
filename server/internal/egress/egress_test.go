package egress

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsBlocked(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1",
		"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "169.254.0.1", "fe80::1", "fd00:ec2::254", "fc00::1",
		"0.0.0.0", "0.1.2.3", "::", "100.100.100.200", "100.64.0.1",
		"224.0.0.1", "255.255.255.255", "198.18.0.1",
		"64:ff9b::7f00:1", "2002:7f00:1::1",
	} {
		if !IsBlocked(netip.MustParseAddr(s)) {
			t.Errorf("%s を断っていません", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "151.101.1.1", "2606:4700::1111", "172.32.0.1", "100.128.0.1"} {
		if IsBlocked(netip.MustParseAddr(s)) {
			t.Errorf("公開のアドレス %s を断っています", s)
		}
	}
	if !IsBlocked(netip.Addr{}) {
		t.Error("無効なアドレスを通しています")
	}
}

// 既定の client は httptest（127.0.0.1）へ繋がず、要求はサーバに届かないこと。
func TestNewClientRefusesLoopback(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("secret\n"))
	}))
	defer srv.Close()

	for _, u := range []string{
		srv.URL,
		strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), // 名前で書いても解決後に断る
	} {
		resp, err := NewClient(5 * time.Second).Get(u)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("%s に繋がりました", u)
		}
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: ErrBlocked ではありません: %v", u, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("要求がサーバに %d 回届きました", n)
	}
}

// 公開のホスト（ここではループバックを公開に見立てる）から内部へのリダイレクトも断ること。
func TestRedirectToInternalIsRefused(t *testing.T) {
	// 169.254.169.254 は試験機から届かないので、届いたかどうかは数えられない。
	// 代わりに、Control が断ったこと（ErrBlocked）で確かめる。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	onlyMetadata := func(a netip.Addr) bool { return !a.IsLoopback() && IsBlocked(a) }
	resp, err := newClient(5*time.Second, onlyMetadata).Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("リダイレクト先のメタデータへ繋ぎました")
	}
	if !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "169.254.169.254") {
		t.Errorf("リダイレクト先を Control が断っていません: %v", err)
	}
}

// file: などへのリダイレクトは追わないこと。
func TestRedirectToOtherSchemeIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "ftp://example.com/x", http.StatusFound)
	}))
	defer srv.Close()
	allowAll := func(netip.Addr) bool { return false }
	resp, err := newClient(5*time.Second, allowAll).Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("ftp: へのリダイレクトを追いました")
	}
}

// Control は名前解決の後のアドレスを受け取るので、名前を見て判定しないこと。
// （DNS の付け替え: 検査の時に公開 IP を返し、繋ぐ時に内部を返す名前でも、
// 繋ぐ時のアドレスで断る）。
func TestControlJudgesTheResolvedAddress(t *testing.T) {
	c := control(IsBlocked)
	if err := c("tcp4", "127.0.0.1:80", nil); !errors.Is(err, ErrBlocked) {
		t.Errorf("127.0.0.1 を通しました: %v", err)
	}
	if err := c("tcp6", "[::ffff:169.254.169.254]:80", nil); !errors.Is(err, ErrBlocked) {
		t.Errorf("IPv4 射影のメタデータを通しました: %v", err)
	}
	if err := c("tcp4", "8.8.8.8:443", nil); err != nil {
		t.Errorf("公開のアドレスを断りました: %v", err)
	}
	if err := c("tcp", "evil.example:80", nil); !errors.Is(err, ErrBlocked) {
		t.Errorf("IP でない接続先を通しました: %v", err)
	}
}

// 環境変数のプロキシを使わないこと（使うと Control はプロキシしか見ない）。
func TestNewClientIgnoresProxyEnv(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://8.8.8.8:3128")
	t.Setenv("HTTPS_PROXY", "http://8.8.8.8:3128")
	tr, ok := NewClient(time.Second).Transport.(*http.Transport)
	if !ok {
		t.Fatal("Transport が *http.Transport ではありません")
	}
	if tr.Proxy != nil {
		t.Error("Proxy が設定されています")
	}
}

func TestValidateURL(t *testing.T) {
	for _, bad := range []string{
		"", "ftp://example.com/x", "file:///etc/passwd", "gopher://x", "http:///path",
		"http://127.0.0.1/", "http://localhost:8080/", "http://LOCALHOST./",
		"http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://[::ffff:10.0.0.1]/",
		"http://10.0.0.5:8222/varz", "http://0.0.0.0/", "http://foo.localhost/",
	} {
		if err := ValidateURL(bad); err == nil {
			t.Errorf("%q を通しました", bad)
		}
	}
	for _, ok := range []string{
		"https://urlhaus.abuse.ch/downloads/csv_recent/",
		"https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
		"http://8.8.8.8/list.txt",
	} {
		if err := ValidateURL(ok); err != nil {
			t.Errorf("%q を断りました: %v", ok, err)
		}
	}
}
