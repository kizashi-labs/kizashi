// Package businesstz は「今日」「朝 8 時」「深夜」を決める業務の時間帯を 1 か所で決める。
//
// サーバの時計は UTC で動く（compose は `TZ: UTC`）。`time.Now().Location()` や
// SQL の CURRENT_DATE で一日を区切ると、日本では朝 9 時が日付の変わり目になり、
// 「朝 8 時」の便は 17 時に出る（2026-12-29 実測）。
package businesstz

import (
	"log/slog"
	"os"
	"time"
)

// EnvVar は業務の時間帯（IANA 名）を渡す環境変数。
const EnvVar = "EDR_BUSINESS_TZ"

// Default は EnvVar が未設定・不正なときの時間帯。
const Default = "Asia/Tokyo"

// Name は業務の時間帯の IANA 名を返す。EnvVar は読み込めたときだけ採用する
// —— SQL の AT TIME ZONE に渡すので、不正な名前を通すと問い合わせごと落ちる。
func Name() string {
	// 既定は最初から置く。失敗した分岐で代わりの値を作らない。
	name := Default
	if v := os.Getenv(EnvVar); v != "" {
		if _, err := time.LoadLocation(v); err != nil {
			slog.Warn("EDR_BUSINESS_TZ が不正なため既定の Asia/Tokyo を使います", "value", v, "error", err)
		} else {
			name = v
		}
	}
	return name
}

// Location は業務の時間帯を返す。
func Location() *time.Location {
	// tzdata の無い環境では既定の時間帯も読めない。日本時間には夏時間が無いので、
	// 固定の UTC+9 を先に置いておけば足りる。
	loc := time.FixedZone("JST", 9*60*60)
	if l, err := time.LoadLocation(Name()); err != nil {
		slog.Warn("業務の時間帯を読み込めないため UTC+9 を使います", "error", err)
	} else {
		loc = l
	}
	return loc
}

// StartOfDay は、t を含む loc の一日の始まり（0 時）を返す。
func StartOfDay(t time.Time, loc *time.Location) time.Time {
	t = t.In(loc)
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
}

// NextDaily は、now より後で最初に来る loc の hour 時ちょうどを返す。
// 翌日は 24 時間を足さずに日付で進める（夏時間のある地域で時刻がずれるため）。
func NextDaily(now time.Time, hour int, loc *time.Location) time.Time {
	now = now.In(loc)
	next := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, loc)
	if !next.After(now) {
		next = time.Date(now.Year(), now.Month(), now.Day()+1, hour, 0, 0, 0, loc)
	}
	return next
}
