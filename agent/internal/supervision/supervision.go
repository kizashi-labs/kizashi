// Package supervision は「このエージェントはウォッチドッグの監督下で動いているか」
// に答える。
//
// ## なぜ要るか
//
// エージェントの自動更新は「エージェントが新しいバイナリを置いて正常終了し、
// **ウォッチドッグが入れ替えて起こし直す**」形になっている（internal/updater の
// Apply）。ウォッチドッグがいなければ、置かれたバイナリは誰にも据えられず、
// 終了したエージェントは誰にも起こされない。
//
// 2026-09-29 に RHEL 機 LINUX-ENDPOINT-01 で実測: 管理画面のインストーラ
// （agent 単体・`Restart=on-failure` の edr-agent.service）で入れた端末が 1.4.20 を
// 受け取り、`.update-pending` を書いて**終了コード 0 で終わった**。systemd は
// 正常終了を起こし直さず、**約 3 時間テレメトリが途絶えた**。サーバから見えたのは
// 「オフライン」だけだった。`Restart=always` の unit（#1286 以降）でも、入れ替える
// 者がいないので旧版のまま 3 回起動し直して、試行の上限で止まるだけである。
//
// ## どう判定するか
//
//  1. ウォッチドッグは子に自分の PID を渡す（tamper.WatchdogPIDEnv、2026-08-11 の
//     #692 から）。**渡された PID が親 PID と一致すれば監督下。** 一致しなければ、
//     親が既に居ない（孤児になって init に拾われた）か、環境変数だけを受け継いだ
//     別の親である。
//  2. それより古いウォッチドッグ（2026-03〜08 の出荷物）は何も渡さない。
//     **親の実行ファイル名に watchdog を含むかで拾う。** これを抜かすと、古い
//     ウォッチドッグの下で正しく更新できている端末から、更新を取り上げてしまう。
//  3. 親が分かって、そのどちらでもなければ監督されていない。
//  4. 親を調べられない（対応していない OS・権限）なら **Unknown**。呼び出し側は
//     従来どおり適用する —— 分からないことを理由に更新を止めない。
package supervision

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/edr-platform/agent/internal/tamper"
)

// State は判定の結果。
type State int

const (
	// Unknown は親を調べられなかった。更新は従来どおり行う。
	Unknown State = iota
	// Supervised はウォッチドッグの下で動いている。
	Supervised
	// Unsupervised はウォッチドッグの下にいない。**更新を適用すると、入れ替える者も
	// 起こし直す者もいない。**
	Unsupervised
)

func (s State) String() string {
	switch s {
	case Supervised:
		return "supervised"
	case Unsupervised:
		return "unsupervised"
	default:
		return "unknown"
	}
}

// Result は判定と、その理由（ログとサーバ報告にそのまま出す）。
type Result struct {
	State  State
	Reason string
	// ParentPID / ParentName は判定に使った親。ParentName は取れなければ空。
	ParentPID  int
	ParentName string
}

// parentNameFunc は pid の実行ファイル名（パスでもよい）を返す。OS ごとの実装は
// parent_<os>.go にある。テストで差し替える。
var parentNameFunc = parentName

// Detect は今のプロセスについて判定する。
func Detect() Result {
	return detect(os.Getenv(tamper.WatchdogPIDEnv), os.Getppid(), parentNameFunc)
}

func detect(envPID string, ppid int, nameOf func(int) (string, error)) Result {
	wdPID, _ := strconv.Atoi(strings.TrimSpace(envPID))
	r := Result{ParentPID: ppid}

	// 1. 渡された PID が親そのもの。いちばん強い証拠なので名前は見ない
	//    （改名されたウォッチドッグでも通る）。
	if wdPID > 0 && wdPID == ppid {
		r.State = Supervised
		r.Reason = fmt.Sprintf("親 PID %d がウォッチドッグから渡された PID と一致", ppid)
		return r
	}

	name, err := nameOf(ppid)
	if err == nil {
		r.ParentName = name
	}

	// 2. 古いウォッチドッグは PID を渡さない。名前で拾う。
	if err == nil && looksLikeWatchdog(name) {
		r.State = Supervised
		r.Reason = fmt.Sprintf("親 %s (PID %d) がウォッチドッグ", name, ppid)
		return r
	}

	// 3. PID を渡されたのに親が違う —— ウォッチドッグは居なくなっている。
	//    名前が取れなくても、この時点で監督されていないことは言える。
	if wdPID > 0 {
		r.State = Unsupervised
		r.Reason = fmt.Sprintf("ウォッチドッグ (PID %d) から起動されたが、今の親は PID %d%s（監督者が居なくなっている）",
			wdPID, ppid, nameSuffix(name, err))
		return r
	}

	if err != nil {
		// 4. 分からない。止めない。
		r.State = Unknown
		r.Reason = fmt.Sprintf("親 (PID %d) を調べられません: %v", ppid, err)
		return r
	}

	r.State = Unsupervised
	r.Reason = fmt.Sprintf("親 %s (PID %d) はウォッチドッグではない（systemd/launchd/SCM などから直接起動されている）",
		name, ppid)
	return r
}

// looksLikeWatchdog は、実行ファイル名がウォッチドッグのものかを答える。
// 出荷名は edr-watchdog / edr-watchdog.exe だが、配置の都合で前置きが付くことが
// あるので部分一致で見る。
func looksLikeWatchdog(name string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(name, `\`, "/")))
	return strings.Contains(base, "watchdog")
}

func nameSuffix(name string, err error) string {
	if err != nil || name == "" {
		return ""
	}
	return " (" + name + ")"
}
