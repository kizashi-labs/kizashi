//go:build windows

package wdrevive

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// waitForExit blocks until the process at pid exits, ctx is cancelled, or the
// handle cannot be opened.
//
// **ポーリングではなくハンドル待ちにする。** 改ざん監視の 5 分周期では、
// SCM が 10〜60 秒で起こし直す正常系に埋もれて一度も観測できない (#1234)。
// ここで見たいのは「落とされた瞬間」なので、OS に待たせるのが正しい。
//
// SYNCHRONIZE だけを要求する。**終了を待つのに他の権限は要らない**ので、
// 取れてしまう権限を握らない。
func waitForExit(ctx context.Context, pid int) error {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("pid %d のハンドルを開けません: %w", pid, err)
	}

	// ctx の取り消しでも降りられるように、待ちを切り刻まず
	// 「プロセス」と「取り消し」の両方を待つ。
	//
	// ★ **ハンドルを閉じるのは待つ側である。** ここで defer CloseHandle を
	// 書くと、ctx が切れて関数が戻った後も goroutine が同じハンドルを
	// 待ち続ける —— そして **Windows のハンドル値は再利用される**ので、
	// いつか無関係なオブジェクトの完了で「ウォッチドッグが死んだ」と
	// 判定しうる。閉じる責任を待つ側に置けば、この窓は開かない。
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer windows.CloseHandle(h)
		_, _ = windows.WaitForSingleObject(h, windows.INFINITE)
	}()

	select {
	case <-ctx.Done():
		// **goroutine は残る。** ウォッチドッグが終われば必ず解けるので、
		// 端末の寿命の中で漏れ続けることはない。ここで無理に起こす手段を
		// 足すと、そちらの方が壊れやすい。
		return ctx.Err()
	case <-done:
		return nil
	}
}

// startService starts the watchdog service through the SCM.
//
// **既に走っているなら成功として扱う。** SCM の復旧アクションがこちらより
// 先に起こしていることは普通にあり、そこで「失敗」を報せると、直っている
// 端末から警告が出る。
//
// **無効化されているサービスは起こさない。** 運用者が意図して止めている
// 可能性があり、そこを押し返すのは製品の越権である。そのまま報告に回す。
func startService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("SCM へ接続できません: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("サービス %s を開けません: %w", name, err)
	}
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return fmt.Errorf("サービス %s の設定を読めません: %w", name, err)
	}
	if cfg.StartType == mgr.StartDisabled {
		return fmt.Errorf("サービス %s は無効化されています（意図的な停止とみなして起こしません）", name)
	}

	st, err := s.Query()
	if err == nil && (st.State == svc.Running || st.State == svc.StartPending) {
		return nil // SCM が先に起こしていた
	}

	if err := s.Start(); err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return nil
		}
		return fmt.Errorf("サービス %s を開始できません: %w", name, err)
	}
	return nil
}

// processStartTime returns when the process at pid was created.
//
// wdrevive はこれを「撃ち手の記録がこのウォッチドッグの生存期間のものか」の
// 下限に使う。PID は再利用されるので、起動より前の記録は別のプロセスに
// ついてのものでありうる。
func processStartTime(pid int) (time.Time, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return time.Time{}, fmt.Errorf("pid %d のハンドルを開けません: %w", pid, err)
	}
	defer windows.CloseHandle(h)

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return time.Time{}, fmt.Errorf("GetProcessTimes(pid=%d): %w", pid, err)
	}
	return time.Unix(0, creation.Nanoseconds()), nil
}
