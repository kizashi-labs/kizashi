// Package egress は、利用者が書いた URL を取りに行く外向きの HTTP を、
// 内部のアドレスへ届かないようにします（SSRF 対策）。
//
// ## なぜ要るのか
//
// 脅威フィードは URL を保存しておき、api と scheduler がそれを取りに行って、
// 応答の各行を全テナント共有の IOC として保存します。宛先を見ていなかったので、
// `http://169.254.169.254/latest/meta-data/...` や compose の内部サービス
// （`http://postgres:5432`・`http://nats-1:8222` など）を指したフィードを作ると、
// **応答本文がそのまま IOC の一覧に並び、画面から読めました**（2026-12-18 の
// 技術見直し A2）。
//
// ## どこで判定するか
//
// URL の文字列ではなく、**名前解決した後に実際に繋ぐアドレス**で判定します
// （net.Dialer.Control）。文字列で見ると、
//
//	DNS の付け替え（検査の時は公開 IP、繋ぐ時は 127.0.0.1）
//	10 進・16 進の IP 表記（http://2852039166/）
//	公開のホストから内部へのリダイレクト
//
// のどれでも抜けます。Control は接続ごとに呼ばれるので、リダイレクト先も
// 同じ検査を通ります。
//
// ★**環境変数のプロキシは使いません。** プロキシを経由すると、Control が見るのは
// プロキシのアドレスだけになり、宛先を検査できません。
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ErrBlocked は内部のアドレスへの接続を断ったときのエラーです。
var ErrBlocked = errors.New("内部のアドレスへの接続は許可されていません")

// blockedPrefixes は、公開の脅威フィードが置かれることの無いアドレス帯です。
// netip.Addr の IsPrivate などで拾えないもの（CGNAT・ベンチマーク用など）も含めます。
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",          // 「この網」。Linux では 0.0.0.0 がループバックに届く
		"100.64.0.0/10",      // CGNAT。Alibaba Cloud のメタデータ（100.100.100.200）を含む
		"192.0.0.0/24",       // IETF プロトコル割り当て
		"192.0.2.0/24",       // 文書用
		"198.18.0.0/15",      // ベンチマーク用
		"198.51.100.0/24",    // 文書用
		"203.0.113.0/24",     // 文書用
		"240.0.0.0/4",        // 予約・ブロードキャスト
		"64:ff9b::/96",       // NAT64。中に IPv4 を埋め込める
		"64:ff9b:1::/48",     // NAT64（ローカル）
		"2001:db8::/32",      // 文書用
		"2002::/16",          // 6to4。中に IPv4 を埋め込める
		"fec0::/10",          // サイトローカル（廃止済み）
		"100::/64",           // 破棄用
		"2001::/32",          // Teredo。中に IPv4 を埋め込める
		"::/128",             // 未指定（IsUnspecified と重なるが明示）
		"fd00:ec2::254/128",  // AWS の IPv6 メタデータ（fc00::/7 に含まれるが明示）
		"169.254.169.254/32", // クラウドのメタデータ（リンクローカルに含まれるが明示）
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// IsBlocked は、そのアドレスへフィードを取りに行ってはならないかを返します。
func IsBlocked(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.Unmap() // ::ffff:127.0.0.1 を 127.0.0.1 として見る
	if a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// control は net.Dialer.Control に渡す関数です。address は名前解決の後の
// 「IP:ポート」なので、DNS の付け替えでは抜けません。
func control(blocked func(netip.Addr) bool) func(network, address string, _ syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: 接続先を読めません (%s)", ErrBlocked, address)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: 接続先が IP ではありません (%s)", ErrBlocked, address)
		}
		if blocked(ip) {
			return fmt.Errorf("%w: %s", ErrBlocked, ip)
		}
		return nil
	}
}

// maxRedirects は追うリダイレクトの上限です（net/http の既定と同じ 10）。
const maxRedirects = 10

// NewClient は、内部のアドレスへ繋がない http.Client を返します。
// timeout は要求 1 回の全体の時間です。
func NewClient(timeout time.Duration) *http.Client {
	return newClient(timeout, IsBlocked)
}

func newClient(timeout time.Duration, blocked func(netip.Addr) bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   control(blocked),
	}
	tr := &http.Transport{
		Proxy: nil, // ★プロキシを経由すると宛先を検査できない（パッケージの説明）
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("リダイレクトが %d 回を超えました", maxRedirects)
			}
			// 宛先のアドレスは接続の時に Control が見る。ここではスキームだけを見る
			// （file: などへ移らせない）。
			if err := checkScheme(req.URL); err != nil {
				return err
			}
			return nil
		},
	}
}

func checkScheme(u *url.URL) error {
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return nil
	}
	return fmt.Errorf("%w: スキーム %q は使えません（http か https）", ErrBlocked, u.Scheme)
}

// ValidateURL は、保存する前に URL の形を確かめます。スキームが http/https で
// ホストがあること、ホストが IP の直書きや localhost なら内部のアドレスでないこと。
//
// ★**これは早めに断って画面に理由を出すためのもので、守りの本体ではありません。**
// ホスト名は保存の後に付け替えられるので、本体は接続の時の検査（NewClient）です。
func ValidateURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("URL を読めません: %w", err)
	}
	if err := checkScheme(u); err != nil {
		return err
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("URL にホスト名がありません")
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return fmt.Errorf("%w: %s", ErrBlocked, host)
	}
	if ip, err := netip.ParseAddr(h); err == nil && IsBlocked(ip) {
		return fmt.Errorf("%w: %s", ErrBlocked, ip)
	}
	return nil
}
