// Package geoblock は、接続元の国で利用者の経路（管理画面・REST）を遮断する
// （ジオブロッキング、台帳 P3-1）。
//
// 判定は配備に 1 つの設定で行う。遮断はログインの前に掛かるので、その時点では
// テナントが決まっていない（migration 580 の冒頭）。
//
// ★**端末の経路には掛けない。** 掛ける場所は api の router が決める
// （`/api/v1/auth/*`・`protected`・`/ws*`）。海外にある端末を切らないため。
//
// ★**分からなければ通す。** 国が引けない（GeoIP が無い・私設アドレス・引き先が
// 答えない）接続は遮断しない。締め出しは戻すのに人手が要るが、通しすぎは
// 例外（always_block）で塞げる。
package geoblock

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// 設定のモード。
const (
	// ModeBlockListed は「action=block の国だけ止める」。
	ModeBlockListed = "block_listed"
	// ModeAllowListed は「action=allow の国だけ通す」。
	ModeAllowListed = "allow_listed"
)

// 国ルールの動作。
const (
	ActionBlock = "block"
	ActionAllow = "allow"
)

// 例外の種類。
const (
	BypassAlwaysAllow = "always_allow"
	BypassAlwaysBlock = "always_block"
)

// Config は配備に 1 つの設定。
type Config struct {
	Enabled bool `json:"enabled"`
	// Enforce が false なら「記録だけ」。遮断に当たる接続を記録して通す。
	Enforce   bool      `json:"enforce"`
	Mode      string    `json:"mode"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by"`
}

// CountryRule は国ごとの動作。
type CountryRule struct {
	ID          string    `json:"id"`
	CountryCode string    `json:"country_code"`
	Action      string    `json:"action"`
	AddedBy     string    `json:"added_by"`
	AddedAt     time.Time `json:"added_at"`
	// ActionCount は直近 30 日にこの国で遮断に当たった接続の数（記録だけを含む）。
	ActionCount int `json:"action_count"`
}

// Exception は国より先に見る IP 範囲。
type Exception struct {
	ID          string     `json:"id"`
	CIDR        string     `json:"cidr"`
	Description string     `json:"description"`
	BypassType  string     `json:"bypass_type"`
	AddedBy     string     `json:"added_by"`
	AddedAt     time.Time  `json:"added_at"`
	ExpiresAt   *time.Time `json:"expires_at"`
}

// Snapshot は判定に使う設定一式。値なので、変更を仮に当てた写しを作って
// 「保存したら自分が締め出されるか」を確かめられる。
type Snapshot struct {
	Config     Config
	Countries  []CountryRule
	Exceptions []Exception
}

// Verdict は 1 件の判定。
type Verdict struct {
	// Match は遮断に当たったこと。Enforce が false なら記録だけで通す。
	Match bool
	// Block は実際に止めること（Match かつ Enforce）。
	Block   bool
	Country string
	Reason  string
}

// UnknownCountry は国が分からないこと（GeoIP の "XX"・私設の "INT"・空）。
func UnknownCountry(code string) bool {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "", "XX", "INT", "ZZ":
		return true
	}
	return false
}

// Decide は接続元 ip（国 country）を判定する。
//
// 順番:
//  1. 無効なら通す
//  2. 期限内の例外: always_allow が当たれば通す（always_block より先）
//  3. 期限内の例外: always_block が当たれば遮断
//  4. 国が分からなければ通す
//  5. block_listed: その国が block なら遮断 ／ allow_listed: その国が allow でなければ遮断
func (s Snapshot) Decide(ip netip.Addr, country string, now time.Time) Verdict {
	country = strings.ToUpper(strings.TrimSpace(country))
	v := Verdict{Country: country}
	if !s.Config.Enabled {
		return v
	}
	if ip.IsValid() {
		ip = ip.Unmap()
		for _, bt := range []string{BypassAlwaysAllow, BypassAlwaysBlock} {
			for _, e := range s.Exceptions {
				if e.BypassType != bt || expired(e, now) || !e.contains(ip) {
					continue
				}
				if bt == BypassAlwaysAllow {
					v.Reason = "例外 " + e.CIDR + " で許可"
					return v
				}
				v.Match = true
				v.Reason = "例外 " + e.CIDR + " で遮断"
				v.Block = s.Config.Enforce
				return v
			}
		}
	}
	if UnknownCountry(country) {
		v.Reason = "国が分からないので通す"
		return v
	}
	action := ""
	for _, r := range s.Countries {
		if r.CountryCode == country {
			action = r.Action
			break
		}
	}
	switch s.Config.Mode {
	case ModeAllowListed:
		if action != ActionAllow {
			v.Match = true
			v.Reason = country + " は許可する国に入っていない"
		}
	default: // block_listed
		if action == ActionBlock {
			v.Match = true
			v.Reason = country + " は遮断する国"
		}
	}
	v.Block = v.Match && s.Config.Enforce
	return v
}

// contains は ip が例外の範囲に入るか。読めない範囲はどこにも当たらない。
// 判定の手前で弾いてある（保存は NormalizeCIDR と Postgres の cidr 型、読み出しは
// Store.Exceptions が読めない値をエラーにする）ので、ここに来るのは試験で
// 手で組んだ値だけ。
func (e Exception) contains(ip netip.Addr) bool {
	p, perr := netip.ParsePrefix(e.CIDR)
	return perr == nil && p.Contains(ip)
}

func expired(e Exception, now time.Time) bool {
	return e.ExpiresAt != nil && !e.ExpiresAt.After(now)
}

// AllowCount は allow の国ルールの数。
func (s Snapshot) AllowCount() int {
	n := 0
	for _, r := range s.Countries {
		if r.Action == ActionAllow {
			n++
		}
	}
	return n
}

// Problem は、この設定を有効にしてはいけない理由（無ければ ""）。
//
// allow_listed で許可する国が 1 つも無いと、国の分かる接続はすべて止まる。
// 運用者が私設アドレスから入っていると自分は通るので、締め出しの検査
// （WouldLockOut）では捕まらない。
func (s Snapshot) Problem() string {
	if s.Config.Enabled && s.Config.Mode == ModeAllowListed && s.AllowCount() == 0 {
		return "許可する国が 1 つも無い状態で「許可した国だけ通す」を有効にすると、" +
			"国の分かる接続がすべて止まります。先に許可する国を足してください"
	}
	return ""
}

// NormalizeCIDR は "203.0.113.5" や "203.0.113.0/24" を正規の範囲にする。
// 読めなければ、何が読めなかったかをエラーで返す（画面にそのまま出す）。
func NormalizeCIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("cidr が空です")
	}
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return "", fmt.Errorf("IP アドレスとして読めません: %w", err)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()).String(), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("CIDR として読めません: %w", err)
	}
	if p.Addr().Is4In6() {
		// ::ffff:0:0/96 より広い範囲は IPv4 に直せない（96 を引くと負になり、
		// PrefixFrom が不正な値を返して DB の cidr 型で 500 になる）。
		if p.Bits() < 96 {
			return "", fmt.Errorf("IPv4 射影アドレスの範囲は /96 以上にしてください（%s）", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked().String(), nil
}

// ValidCountryCode は ISO 3166-1 alpha-2 の形か。
func ValidCountryCode(code string) bool {
	if len(code) != 2 {
		return false
	}
	for _, r := range code {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return !UnknownCountry(code)
}
