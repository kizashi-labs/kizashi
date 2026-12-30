// Package wdrevive lets a surviving agent put its supervisor back.
//
// # なぜ要るのか
//
// **監督者を先に落とすのが攻撃の定石**で、この製品はそれを前提に SCM の
// 復旧アクションを入れている。ただし SCM は**遅い**: 10 秒 / 30 秒 / 60 秒と
// 伸び、3 段目の 60 秒が以降の失敗すべてに繰り返される（7031 の
// 「It has done this 7 time(s) ... 60000 milliseconds」で実測）。監督者不在の
// 60 秒は、エージェントが孤児として走り、自己更新も届かず、次に落とされても
// 誰も起こさない時間である。攻撃者が 60 秒ごとに落とせば、その状態が続く。
//
// ★ 当初ここには「3 回で尽き、SCM はもう起こさない（実測 7 分不在）」と
// 書いていたが、**どちらも誤り**だった。3 段目は繰り返されるし、7 分不在は
// 起きていなかった —— SCM のイベントログでは、その間サービスは動き続けて
// いた（16:23 の kill はサービスのプロセスを止めていない）。#1233 参照。
//
// # なぜエージェントが起こせるのか
//
// **攻撃の筋が、そのまま条件になっている。** 監督者だけを落とすと、
// エージェントは孤児として生き残る —— つまり**起こす主体がその場にいる**。
//
//   - エージェントはウォッチドッグの子なので LocalSystem で走っており、
//     SCM を叩ける
//   - ウォッチドッグの PID は既に `tamper.WatchdogPIDEnv` で渡っている。
//     Windows なら待機ハンドルで**即座に**死を知れる。5 分周期の改ざん監視
//     (#1234) を待つ必要はない
//
// # 正常な停止と喧嘩しない
//
// `Stop-Service` の経路では、ウォッチドッグが先に**エージェントへ終了シグナルを
// 送ってから**自分を終う（実測ログの「エージェントに終了シグナルを送信します」）。
// そのときエージェントは既に停止に入っているので、ここへは到達しない。
// **生き残るのは異常終了のときだけ**、という区別が自然に付く。
//
// # 何を守らないか
//
// **管理者権限の攻撃者は止められない。** サービスを削除する、無効化する、
// 実行ファイルを消す —— どれも通る。ここが上げるのは「1 回の kill では
// 終わらない」という**コスト**であって、不可能にはしない。本当の解は
// カーネル側（Windows の prevention ドライバ）で、それは出荷版に入っていない
// 別の層である。`internal/uninstallguard` の冒頭が同じことを書いている。
package wdrevive

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/edr-platform/agent/internal/killattr"
)

// ServiceName is the Windows service the watchdog runs as.
//
// インストーラ（配信スクリプト・install.ps1・MSI）はどれもこの名前で登録する。
// 環境変数で上書きできるのは試験と、名前を変えて入れた端末のため。
const ServiceName = "EDRWatchdog"

// ServiceNameEnv overrides ServiceName.
const ServiceNameEnv = "EDR_WATCHDOG_SERVICE"

// maxAttempts caps how many times one agent process tries.
//
// **1 回で足りるのが普通である。** 起こしたウォッチドッグは監督ループに入る前に
// 孤児（＝この私）を止めて自分の子を起こし直すので (#1190)、2 回目に届く前に
// この プロセスは消える。上限があるのは、起こしても即座に落ちる実体を相手に
// したときに**無限に叩き続けない**ためで、そこは保護観察
// (`internal/wdupdate`) が別に受け持っている。
const maxAttempts = 3

// retryDelay spaces the attempts out.
const retryDelay = 15 * time.Second

// killerWait bounds how long revive waits to learn who killed the watchdog.
//
// 死は待機ハンドルで即座に分かるが、殺した者の記録（Windows の ETW 監査）は
// バッファ単位で最大 1 秒遅れて届く。**監査が動いていないときは待たない**
// （killattr.Await）ので、既定の端末で復帰が遅れることはない。
const killerWait = 2 * time.Second

// ErrUnsupported is returned by Start on platforms without a service manager.
var ErrUnsupported = errors.New("このプラットフォームでは対応していません")

// Reviver waits for the supervising watchdog to die and puts it back.
type Reviver struct {
	pid  int
	name string

	// report は所見の送り先。**起こすより先に、必ず呼び終える。**
	//
	// ここを省くと、**復帰が速いほど攻撃が見えなくなる。** 改ざん監視は 5 分
	// 周期なので、2 秒で起こし直すと `watchdog_missing` は一度も鳴らない。
	// 「直ったから報せなくてよい」ではない —— 監督者が落とされた事実は、
	// 直ったかどうかとは別に SOC が知るべきものである。
	//
	// ★ **順序は「あると良い」ではなく、成立条件である。**
	//
	// 起こした新しいウォッチドッグは、監督ループに入る前に孤児 —— つまり
	// いま報告しようとしている**この私** —— を止める (#1190)。実測では
	// その間 **約 100ms**。先に起こすと、送信が終わる前に殺される。
	//
	// 2026-09-24 の実機検証でまさにこれを踏んだ: 復帰は成功したのに
	// `EDR Watchdog Missing` が DB に 1 件も入らなかった。**攻撃が成功した
	// ように見えないまま、記録だけが消える**という最悪の形である。
	report func(target int, detail string)

	// 以下は試験のための差し替え口。既定は OS ごとの実装。
	waitExit func(ctx context.Context, pid int) error
	start    func(name string) error
	// killer は、ウォッチドッグを終了させようとした者を引く。記録が無ければ false。
	killer func(ctx context.Context, pid int) (killattr.Killer, bool)
	// startTime は、待ち始めたときのウォッチドッグの起動時刻を引く。
	// 記録がこのウォッチドッグの生存期間のものかを確かめるのに使う。
	startTime func(pid int) (time.Time, error)
	// now は時計の差し替え口（検査用）。
	now func() time.Time

	attempts int
	sleep    func(ctx context.Context, d time.Duration)
}

// New returns a Reviver for the watchdog at pid. A pid <= 0 (the agent was not
// started by a watchdog — a container, or development) yields nil: there is
// nothing to revive, and inventing a target would restart a service the operator
// never installed.
func New(pid int, report func(target int, detail string)) *Reviver {
	if pid <= 0 || report == nil {
		return nil
	}
	name := os.Getenv(ServiceNameEnv)
	if name == "" {
		name = ServiceName
	}
	return &Reviver{
		pid:       pid,
		name:      name,
		report:    report,
		waitExit:  waitForExit,
		start:     startService,
		killer:    awaitKiller,
		startTime: processStartTime,
		now:       time.Now,
		sleep:     sleepCtx,
	}
}

// Run blocks until ctx is cancelled or the watchdog has been dealt with.
//
// A nil Reviver returns immediately so callers do not have to branch.
func (r *Reviver) Run(ctx context.Context) {
	if r == nil {
		return
	}
	// **生きているうちに起動時刻を取る。** 死んだ後では引けない。
	// 取れなければゼロのままで、下限による絞り込みは行わない（killattr の
	// 保持期間 5 分が上限になる）。
	var started time.Time
	if r.startTime != nil {
		if t, err := r.startTime(r.pid); err == nil {
			started = t
		}
	}
	if err := r.waitExit(ctx, r.pid); err != nil {
		if errors.Is(err, ErrUnsupported) {
			slog.Debug("[wdrevive] このプラットフォームでは監督者の復帰を行いません")
			return
		}
		// **待てないことを「死んでいない」と読まない。** ハンドルを開けない
		// のは権限やハンドル枯渇でも起きるので、ここで復帰に踏み切ると
		// 生きている監督者に向けて StartService を撃つことになる。黙って降りる。
		slog.Warn("[wdrevive] ウォッチドッグの終了を待てません。復帰は行いません",
			"pid", r.pid, "error", err)
		return
	}

	// ctx が切れているなら、これは**こちらの停止**である。停止の途中で
	// 監督者が先に消えるのは正常な順序なので、起こし直さない。
	if ctx.Err() != nil {
		return
	}

	r.revive(ctx, started)
}

// revive reports the death first, then tries to start the service back up.
//
// ★ **報告が先である。** 起こした新しいウォッチドッグは監督ループに入る前に
// 孤児（この私）を止めるので、後回しにすると送信が間に合わない。詳細は
// Reviver.report のコメント。
//
// started はウォッチドッグの起動時刻（不明ならゼロ）。
func (r *Reviver) revive(ctx context.Context, started time.Time) {
	// **最初の 1 件は、起こす前に送り終える。** 成否によらず、監督者が
	// 落とされた事実そのものが SOC の知るべき情報である。
	//
	// 撃ち手が分かっていれば載せる。**分からないことは「誰も殺していない」
	// ではない**ので、分からなければ何も書かない（推測を書かない）。
	//
	// ★ **「終了させた」ではなく「終了を試みた」と書く。** 監査は呼び出しの
	// 成否で絞っていない（ReturnCode の形を実機で確かめていない）ので、
	// 記録にあるのは試みである。さらに、記録がこのウォッチドッグの生存期間
	// （起動から死亡の直前まで）のものに限る。PID は再利用されるので、
	// それ以前の記録は別のプロセスについてのものでありうる。
	detail := "ウォッチドッグのプロセスが消滅しました。エージェントが " +
		r.name + " を起こし直します"
	var killerAttrs []any
	if r.killer != nil {
		died := time.Now()
		if r.now != nil {
			died = r.now()
		}
		if k, ok := r.killer(ctx, r.pid); ok && withinLifetime(k.At, started, died) {
			detail += "（終了を試みたプロセス: " + describeKiller(k) + "）"
			killerAttrs = []any{"killer_pid", k.PID, "killer_image", k.Image}
		}
	}
	r.report(r.pid, detail)
	slog.Warn("[wdrevive] 監督者が消滅しました。起こし直します",
		append([]any{"service", r.name, "dead_pid", r.pid}, killerAttrs...)...)

	for r.attempts < maxAttempts {
		if ctx.Err() != nil {
			return
		}
		r.attempts++

		err := r.start(r.name)
		switch {
		case err == nil:
			// **2 件目は出さない。** 上で既に報せてある。ここで重ねると、
			// 1 回の kill が 2 件のアラートになり、件数が攻撃の回数を表さなくなる。
			slog.Warn("[wdrevive] 監督者を起こし直しました",
				"service", r.name, "dead_pid", r.pid, "attempt", r.attempts)
			return
		case errors.Is(err, ErrUnsupported):
			return
		}

		slog.Warn("[wdrevive] 監督者を起こし直せませんでした",
			"service", r.name, "attempt", r.attempts, "max", maxAttempts, "error", err)

		if r.attempts >= maxAttempts {
			// **諦めたことは別に報せる。** 上の 1 件は「落とされた」であって
			// 「戻せなかった」ではない。監督者の居ない端末が「静かな正常」に
			// 見えるのが、この repo が何度も踏んだ型である。
			r.report(r.pid,
				"ウォッチドッグが消滅し、"+r.name+" を起こし直せませんでした: "+err.Error())
			slog.Error("[wdrevive] 監督者を起こし直せません。この端末は監督されていません",
				"service", r.name, "attempts", r.attempts, "error", err)
			return
		}
		r.sleep(ctx, retryDelay)
	}
}

func awaitKiller(ctx context.Context, pid int) (killattr.Killer, bool) {
	if pid <= 0 {
		return killattr.Killer{}, false
	}
	return killattr.Await(ctx, uint32(pid), killerWait)
}

// clockSlack tolerates the gap between the ETW event clock and time.Now.
const clockSlack = time.Second

// withinLifetime reports whether a kill record at `at` can be about the
// watchdog that started at `started` (zero: unknown) and was seen dead at
// `died`.
func withinLifetime(at, started, died time.Time) bool {
	if at.IsZero() {
		return false
	}
	if !started.IsZero() && at.Before(started.Add(-clockSlack)) {
		return false
	}
	return !at.After(died.Add(clockSlack))
}

func describeKiller(k killattr.Killer) string {
	if k.Image == "" {
		return fmt.Sprintf("pid %d（実行ファイル名は取得できず）", k.PID)
	}
	return fmt.Sprintf("pid %d %s (%s)", k.PID, filepath.Base(k.Image), k.Image)
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
