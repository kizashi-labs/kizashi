package agentlock

import (
	"errors"
	"fmt"
	"time"
)

// Action は StopExisting が何をしたかを表す。
type Action string

const (
	// ActionNone — エージェントは走っていなかった。
	ActionNone Action = "none"
	// ActionStopped — 走っていた孤児を止めた。
	ActionStopped Action = "stopped"
	// ActionRefused — 走ってはいるが、止める判断を**わざと見送った**。
	// 誰を止めればよいかが確かめられないときに限る。
	ActionRefused Action = "refused"
)

// DefaultGrace は孤児に終了を促してから強制終了するまでの猶予。
// ウォッチドッグが自分の子を畳むときの 15 秒 (cmd/watchdog/main.go) に合わせる。
const DefaultGrace = 15 * time.Second

// forceWait は強制終了のあとロックが空くのを待つ上限。
// 強制終了に猶予は要らないが、OS がプロセスを片付けてハンドルを閉じるまでには
// わずかに時間がかかる。
const forceWait = 5 * time.Second

// Outcome は StopExisting の結果。ログにそのまま出せるだけの材料を持つ。
type Outcome struct {
	Action Action
	Holder *Holder
	// Reason は ActionRefused のときに「なぜ見送ったか」を人間に説明する。
	Reason string
	// Forced は促しでは死なず強制終了に至ったことを示す。
	Forced bool
}

// テストから差し替える。実プロセスを殺す経路は、そうしないと検査できない。
var (
	terminateFn = terminateProcess
	killFn      = killProcess
	imageFn     = ProcessImage
)

// StopExisting は dataDir のロックを握っている既存のエージェントを止める。
//
// ## なぜ「引き取る」ではなく「止めて起こし直す」なのか
//
// 孤児を監督対象として引き取る案も検討したが、引き取っても**監督にならない**:
//
//   - 孤児の stdout/stderr は死んだ親に繋がっている。Go のパニックのスタックは
//     そこにしか出ないので、引き取った瞬間から落ちた理由が残らなくなる
//     （cmd/watchdog/main.go の runAgent がわざわざ握っている出力である）
//   - 孤児の `EDR_WATCHDOG_PID` は**死んだウォッチドッグを指したまま**で、
//     後から書き換える方法が無い。孤児の自己保護モニタは 5 分以内に必ず
//     `watchdog_missing` を上げ続ける
//   - 孤児は `EDR_WATCHDOG_SELF` を渡された世代とは限らず、自己更新の据え付けを
//     誰も引き受けられない。実体だけ新しくなっても孤児は古いまま走る
//   - os/exec の子でないプロセスの終了待ちは OS ごとの実装
//     (Windows は OpenProcess+WaitForSingleObject、Linux は pidfd_open か /proc の
//     ポーリング) を新たに要求する。**引き取るコストを払っても、上の 3 つは
//     どれも直らない。**
//
// 止めて起こし直せば、出力も PID も更新経路も 1 世代で揃う。
//
// ## 改ざん検知との噛み合い
//
// 孤児は、親を殺された時点で正しく `watchdog_missing` を上げる（上げるべきで
// ある —— 監督者を先に落とすのは攻撃の定石で、それこそが見たい徴候だ）。その
// 直後にここが孤児を止めることになるが、**矛盾しない**:
//
//   - `watchdog_missing` は spool 経由でディスクに残るので、孤児を止めても
//     失われない。起こし直したエージェントが送る (internal/tamper/spool.go)
//   - ここで止めた孤児について `agent_exited` は**鳴らない**。あの finding は
//     ウォッチドッグが自分の子の予期せぬ死を見たときだけ記録するもので
//     (cmd/watchdog/main.go の recordAgentDeath)、孤児はそもそも子ではない。
//     正規の停止が改ざんとして二重に鳴ることはない
func StopExisting(dataDir string, grace time.Duration) (Outcome, error) {
	if grace <= 0 {
		grace = DefaultGrace
	}

	holder, held, err := Peek(dataDir)
	if !held {
		if err != nil {
			// ロックの有無そのものを問えなかった。走っていないとは言えない。
			return Outcome{Action: ActionRefused, Reason: "ロックを確認できません"}, err
		}
		return Outcome{Action: ActionNone}, nil
	}

	out := Outcome{Holder: holder}

	if holder == nil || holder.PID <= 0 {
		// ロックは握られているのに記録が読めない。生きている相手は確かに
		// いるが、**誰なのかが分からない以上、何も殺してはいけない。**
		out.Action = ActionRefused
		out.Reason = fmt.Sprintf("ロックは握られていますが、保持者の記録を読めません: %v", err)
		return out, nil
	}

	// 殺す直前の二重確認。ロックが identity の証明なので、**引けなかったときは
	// 止める**（引けないのは権限や OS の都合であって、相手が別物である証拠では
	// ない）。引けたうえで食い違ったときだけ見送る。
	if img, ierr := imageFn(holder.PID); ierr == nil && !SameImage(holder.Exe, img) {
		out.Action = ActionRefused
		out.Reason = fmt.Sprintf("PID %d の実体が記録と一致しません (記録=%s, 実際=%s)",
			holder.PID, holder.Exe, img)
		return out, nil
	} else if ierr != nil && !errors.Is(ierr, ErrImageUnavailable) {
		out.Action = ActionRefused
		out.Reason = fmt.Sprintf("PID %d の実体を確認できません: %v", holder.PID, ierr)
		return out, nil
	}

	if err := terminateFn(holder.PID); err != nil {
		// 促しに失敗しても、まだ強制終了の目がある。記録して先へ進む。
		out.Reason = fmt.Sprintf("終了要求に失敗しました: %v", err)
	}
	if waitFree(dataDir, grace) {
		out.Action = ActionStopped
		return out, nil
	}

	if err := killFn(holder.PID); err != nil {
		out.Action = ActionRefused
		out.Reason = fmt.Sprintf("PID %d を強制終了できません: %v", holder.PID, err)
		return out, err
	}
	out.Forced = true
	if waitFree(dataDir, forceWait) {
		out.Action = ActionStopped
		return out, nil
	}

	out.Action = ActionRefused
	out.Reason = fmt.Sprintf("PID %d を強制終了しましたがロックが解放されません", holder.PID)
	return out, fmt.Errorf("既存エージェント (PID %d) を止められませんでした", holder.PID)
}

// waitFree はロックが空くのを待つ。
//
// **空いたことが死んだことの証明である。** OS はプロセスの死でロックを必ず
// 解放するので、PID の生死を別に問い合わせる必要がない。
func waitFree(dataDir string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if _, held, err := Peek(dataDir); err == nil && !held {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}
