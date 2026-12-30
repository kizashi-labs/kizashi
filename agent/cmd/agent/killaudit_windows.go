//go:build windows

package main

import (
	"context"
	"log/slog"

	winplatform "github.com/edr-platform/agent/internal/platform/windows"
)

// startKillAudit records who terminates processes (EDR_AGENT_KILL_AUDIT=1 only)
// so that wdrevive can name whoever killed the watchdog.
func startKillAudit(ctx context.Context) {
	if err := winplatform.NewETWKillAuditCollector().Start(ctx); err != nil {
		slog.Warn("[kill-audit] ウォッチドッグを終了させた者は記録されません", "error", err)
	}
}
