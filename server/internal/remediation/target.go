package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/edr-platform/server/internal/notification"
)

// AlertTarget は警報の元のイベントから引いた、修復の対象（台帳 P5-48）。
//
// 以前、修復が警報から受け取るのは深刻度とタグだけで、kill_process は pid を、
// quarantine_file はパスを持てなかった（組み込みの rem-003 は空のパスしか送れず、
// 無効のままだった）。規則の Params に値が書かれていればそちらを優先する。
type AlertTarget struct {
	FilePath    string
	PID         string
	ProcessName string

	// IsolationElsewhere は、隔離の判断がこの警報を作った側で済んでいること
	// （server-detect の警報。規則の auto_isolate で自分で隔離を決める）。立っていると、
	// 修復は**隔離（と解除）のアクションだけ**を外して規則を走らせる（利用者の判断
	// 2026-12-04・2026-12-14、台帳 P5-48）。規則が「隔離しない」と決めている警報（誤検知を
	// 避けて auto_isolate を切った Sigma など）まで rem-001 が隔離しに行かないようにする。
	// 外したことは実行ログ（status=isolation_elsewhere、アクションの isolation_elsewhere）に
	// 残る。以前は規則ごと飛ばしたので、通知も記録も出なかった。
	IsolationElsewhere bool

	// 以下はエンジンの中で埋める（呼び手は渡さなくてよい）。通知の文面に使う。
	Hostname string
	Severity int
	RuleName string
}

// TargetFromEvent は平らにしたイベント（flattenNormalizedEvent の形）から対象を引く。
//
//	ファイルのイベント   path（変更・作成されたファイル）
//	プロセスのイベント   image_path（実行ファイル）
//
// ハッシュの IOC はどちらのイベントにも当たる（fileSha256 / imageSha256）ので、
// 当たったものの実体のパスを返す。無ければ空のまま —— 空のパスで検疫は送らない
// （engine が断る）。
func TargetFromEvent(event map[string]interface{}) AlertTarget {
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := event[k]; ok && v != nil {
				if s := strings.TrimSpace(scalarString(v)); s != "" && s != "0" {
					return s
				}
			}
		}
		return ""
	}
	return AlertTarget{
		FilePath:    str("path", "file_path", "image_path"),
		PID:         str("pid"),
		ProcessName: str("process_name"),
	}
}

// scalarString は値を文字列にする。**数値は 10 進の整数で書く。** イベントは JSON を
// map[string]interface{} に読んだものなので数値は float64 で、fmt.Sprint だと
// 1234567 が "1.234567e+06" になり、kill_process の ParseUint が断る
// （#2223 の Codex の指摘。7 桁の pid は Linux でも Windows でもありうる）。
func scalarString(v interface{}) string {
	switch n := v.(type) {
	case float64:
		if n == math.Trunc(n) && !math.IsInf(n, 0) && math.Abs(n) < 1<<53 {
			return strconv.FormatInt(int64(n), 10)
		}
		return strconv.FormatFloat(n, 'f', -1, 64)
	case float32:
		return scalarString(float64(n))
	case json.Number:
		return n.String()
	default:
		return fmt.Sprint(v)
	}
}

// Notifier は notify アクションの送り先。*notification.Dispatcher が満たす。
type Notifier interface {
	Notify(ctx context.Context, n *notification.AlertNotification) notification.NotifyResult
	EnabledChannels() int
}

// SetNotifier は notify アクションの送り先を繋ぐ。
func (e *Engine) SetNotifier(n Notifier) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.notifier = n
}

// tagMatches は規則のタグと警報のタグを比べる。
//
// 警報のタグは出どころで形が違う: Sigma は `attack.t1110`、待機系は `T1110`、
// IOC は `ioc` と種類（`hash` など）。以前は完全一致（EqualFold）だけで、組み込みの
// rem-002〜004 が待つ語彙（`ransomware`・`hash_match`・`brute_force` など）を出す
// 警報が無く、**有効でも一度も当たらなかった**（台帳 P5-48）。
//
// 大文字小文字と先頭の `attack.` を無視し、規則が技法（`t1110`）なら副技法
// （`t1110.001`）にも当たる。
func tagMatches(ruleTag, alertTag string) bool {
	r, a := normTag(ruleTag), normTag(alertTag)
	if r == "" || a == "" {
		return false
	}
	return r == a || strings.HasPrefix(a, r+".")
}

func normTag(t string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(t)), "attack.")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ruleIsolates は規則が隔離（または解除）を含むか。
func ruleIsolates(rule *RemediationRule) bool {
	for _, a := range rule.Actions {
		if isIsolationAction(a.Type) {
			return true
		}
	}
	return false
}
