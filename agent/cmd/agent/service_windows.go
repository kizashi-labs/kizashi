//go:build windows

package main

import (
	"fmt"
	"log/slog"

	"golang.org/x/sys/windows/svc"
)

type edrWindowsSvc struct {
	cancel func()
}

func (s *edrWindowsSvc) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range r {
		switch c.Cmd {
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			s.cancel()
			return false, 0
		}
	}
	return false, 0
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
		go func() {
			if err := svc.Run("EDRAgent", &edrWindowsSvc{cancel: cancel}); err != nil {
				slog.Error("Windows SCM dispatcher error", "error", err)
			}
		}()
	}
	return nil
}
