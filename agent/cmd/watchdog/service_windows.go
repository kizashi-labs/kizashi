//go:build windows

// service_windows.go — Windows Service Control Manager integration.
//
// **install.ps1 は watchdog を Windows サービスとして登録します。**
//
//	New-Service -Name EDRWatchdog -BinaryPathName "…\edr-watchdog.exe --agent …"
//
// サービスとして起動されたプロセスは、SCM に「自分はサービスだ」と名乗り、
// 状態を報告し続けなければなりません。名乗らないと SCM は起動失敗と見なして
// プロセスを終了させます。**watchdog にはその実装がありませんでした。**
//
// 2026-08-31、検証端末で実際に確認しました。watchdog を ImagePath に設定して
// サービスを起動すると、そのまま STOPPED になります（`--help` は動くので
// バイナリ自体は正常）。**エージェントを監督する役目のプロセスが、
// サービスとしては一度も立ち上がれない状態でした。**
//
// その端末が動いていたのは、古いインストーラが agent を直接サービス登録して
// いたから ——「watchdog を挟む」という設計が、そこだけ成立していませんでした。
//
// 実装は agent 側 (cmd/agent/service_windows.go) と同じ形です。違うのは
// **名乗るサービス名だけ**で、agent は "EDRAgent"、こちらは "EDRWatchdog" です。
// 取り違えると SCM は別のサービスのハンドラだと判断して接続を拒みます。
package main

import (
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// serviceName は install.ps1 が登録する名前。**ここを取り違えると SCM は別の
// サービスのハンドラだと判断して接続を拒む。**
const serviceName = "EDRWatchdog"

// selfUpdateExitCode は「自己更新を据えたので起こし直してほしい」を SCM へ伝える
// 終了コード。**0 は使えない** —— 0 は「正常に停止した」で、復旧アクションは
// 走らず、サービスは二度と起きない（2026-09-09 に実測）。
const selfUpdateExitCode = 1

var (
	// runningAsService は SCM 配下で動いているか。対話実行で自分から終了すると、
	// 起こし直す者がいないまま端末が無防備になるので、restartSelf が見る。
	runningAsService atomic.Bool

	// restartConfigVerified は「エラー終了で起こし直してもらえる」ことを
	// **読み直して確かめた**か。推測では立てない —— 立て損ねたまま自分から
	// 終了すると、ウォッチドッグもエージェントも居ない端末が残る。
	restartConfigVerified atomic.Bool

	selfExitOnce sync.Once
	selfExitCh   = make(chan struct{})
)

// requestServiceRestart は Execute に「エラー終了で返せ」と伝える。
func requestServiceRestart() {
	selfExitOnce.Do(func() { close(selfExitCh) })
}

// watchdogService reports state to the SCM and cancels the supervisor loop on
// stop/shutdown so the child agent is torn down with us.
type watchdogService struct {
	cancel func()
}

func (s *watchdogService) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c, ok := <-r:
			if !ok {
				return false, 0
			}
			switch c.Cmd {
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				// **子プロセスごと畳みます。** ここで cancel しないと、SCM は
				// watchdog を停止済みと記録する一方で、監督されていない agent が
				// 残ります。次の起動で二重に走ることになります。
				s.cancel()
				return false, 0
			default:
				changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			}

		case <-selfExitCh:
			// **自己更新を据えたので、エラー終了を申告して起こし直してもらう。**
			// 新しい実体は既にディスク上の同じ場所にあるので、SCM が復旧アクションで
			// 起こすと新版が上がる（2026-09-09 に実測）。
			slog.Info("[watchdog] 新しい実体を据えました。SCM に再起動を要求します",
				"exit_code", selfUpdateExitCode)
			changes <- svc.Status{State: svc.StopPending}
			s.cancel()
			return false, selfUpdateExitCode
		}
	}
}

// ensureRestartConfig は「エラー終了しても SCM が起こし直してくれる」状態を作る。
//
// ★ **走っているサービス自身がこれを書き換えられる**ことを実測してある
// （LocalSystem は SERVICE_CHANGE_CONFIG を持つ）。だから**インストーラを配り
// 直さなくても、新しいウォッチドッグが入った端末には自分で届く**。
// install.ps1 も新規インストール時に同じ設定を入れるが、既存端末はこちらで拾う。
//
// ★ 立てたつもりで進まない。**読み直して確かめてから** restartConfigVerified を
// 立てる。立て損ねたまま自分から終了すると、ウォッチドッグもエージェントも
// 居ない端末が残る。
func ensureRestartConfig() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("SCM へ接続できません: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("自分のサービス (%s) を開けません: %w", serviceName, err)
	}
	defer s.Close()

	// 復旧アクションが空なら入れる。install.ps1 は入れているが、古い端末や
	// 手で登録された端末では空のことがある。**空のまま TRUE にしても、
	// 「何もしない」が走るだけで起こし直してもらえない。**
	if acts, err := s.RecoveryActions(); err == nil && len(acts) == 0 {
		if err := s.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		}, 86400); err != nil {
			return fmt.Errorf("復旧アクションを設定できません: %w", err)
		}
		slog.Info("[watchdog] SCM の復旧アクションが空だったので設定しました")
	}

	if on, err := s.RecoveryActionsOnNonCrashFailures(); err != nil {
		return fmt.Errorf("復旧フラグを読めません: %w", err)
	} else if !on {
		if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
			return fmt.Errorf("復旧フラグを立てられません: %w", err)
		}
	}

	// **読み直す。** 書けたことと、効いていることは別。
	on, err := s.RecoveryActionsOnNonCrashFailures()
	if err != nil {
		return fmt.Errorf("復旧フラグを読み直せません: %w", err)
	}
	if !on {
		return fmt.Errorf("復旧フラグが立っていません（書き込みは成功したように見えました）")
	}
	acts, err := s.RecoveryActions()
	if err != nil || len(acts) == 0 {
		return fmt.Errorf("復旧アクションが空です（起こし直してもらえません）: %v", err)
	}
	restartConfigVerified.Store(true)
	return nil
}

// startWindowsServiceIfNeeded registers with the Windows Service Control Manager
// when the process is started as a service. It is a no-op in interactive mode,
// so running the binary from a console keeps working unchanged.
//
// ★ **判定に失敗したら黙って抜けない。**
//
// svc.IsWindowsService() が error を返したとき「サービスではない」と扱って
// 抜けると、実際にはサービスとして起動されていた場合に SCM へ名乗らないまま
// になり、**#914 が直したはずの「サービス登録されるのに起動できない」が
// そっくり再発する**。しかも判定できなかったこと自体がどこにも残らない。
//
// 判定できないときに登録を強行することはできない（対話起動で svc.Run は
// 失敗する）ので、動作としては見送るしかない。**見送ることと、見送ったことを
// 報せないことは別**なので、error を返して呼び出し側に記録させる。
func startWindowsServiceIfNeeded(cancel func()) error {
	ok, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("サービスとして起動されたかを判定できません: %w", err)
	}
	if ok {
		runningAsService.Store(true)
		// **自己更新のための再起動経路をここで用意する。** 失敗しても起動は
		// 続ける（監督は続けられる）が、その端末では自己更新を行わない
		// —— restartSelf が restartConfigVerified を見て中止する。
		if err := ensureRestartConfig(); err != nil {
			slog.Warn("[watchdog] SCM の復旧設定を用意できませんでした。"+
				"この端末ではウォッチドッグの自己更新を行いません", "error", err)
		}
		go func() {
			if err := svc.Run(serviceName, &watchdogService{cancel: cancel}); err != nil {
				slog.Error("Windows SCM dispatcher error", "error", err)
			}
		}()
	}
	return nil
}
