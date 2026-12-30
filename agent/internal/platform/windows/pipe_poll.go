//go:build windows

package windows

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"github.com/edr-platform/agent/internal/collector"
)

// pipe_created comes from listing \\.\pipe\*, not from ETW.
//
// **Microsoft-Windows-Kernel-File never reports NPFS** (P1-22, measured
// 2026-11-16 on ENDPOINT-01 with scripts/probe-namedpipe-etw.ps1): the same 40 s
// window showed an ordinary control file 26 times and 6 pipes 0 times, and
// 88,482 Kernel-File events over 15 min held no \Device\NamedPipe path. The
// ETW branch in pipe_etw.go therefore never emitted anything; this poller is
// the source now. Listing the pipe directory does not connect to any pipe.
const (
	pipePollInterval = 2 * time.Second
	// pipePollMaxPerScan caps one scan's emissions. The first scan reports every
	// existing pipe (a few hundred on a busy box); a burst beyond this is
	// counted and reported on the next scans instead of flooding one batch.
	pipePollMaxPerScan = 256
	// pipePollSilentAfter: a scan succeeds every 2 s, so 5 min without one is
	// a broken listing, not a quiet host.
	pipePollSilentAfter = 5 * time.Minute
)

var (
	// pipePollScans counts successful listings (liveness: does the source work).
	pipePollScans atomic.Uint64
	// pipePollEmitted counts pipe_created events actually sent.
	pipePollEmitted atomic.Uint64
	// pipePollDeferred counts names held back by pipePollMaxPerScan.
	pipePollDeferred atomic.Uint64
)

// listNamedPipes returns the names under \\.\pipe\ (without the prefix).
func listNamedPipes() ([]string, error) {
	pattern, err := windows.UTF16PtrFromString(`\\.\pipe\*`)
	if err != nil {
		return nil, err
	}
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(pattern, &fd)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.FindClose(h) }()
	var names []string
	for {
		names = append(names, windows.UTF16ToString(fd.FileName[:]))
		if err := windows.FindNextFile(h, &fd); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return names, nil
			}
			return names, err
		}
	}
}

// runPipePoll emits a pipe_created event for every pipe name that appears.
func (c *ETWPipeCollector) runPipePoll(ctx context.Context) {
	registerETWLiveness(ctx, "pipe-poll", sensorPipePoll, pipePollSilentAfter, pipePollScans.Load)
	tr := collector.NewPipeNameTracker()
	var pending []string
	t := time.NewTicker(pipePollInterval)
	defer t.Stop()
	failures := 0
	for {
		names, err := listNamedPipes()
		if err != nil {
			failures++
			// The first failure and then every 150th (~5 min) are logged; the
			// liveness watch reports the sustained case to the server.
			if failures == 1 || failures%150 == 0 {
				slog.Warn("[pipe_created] パイプ一覧を取得できませんでした", "error", err, "failures", failures)
			}
		} else {
			failures = 0
			pipePollScans.Add(1)
			pending = append(pending, tr.Observe(names)...)
			n := len(pending)
			if n > pipePollMaxPerScan {
				n = pipePollMaxPerScan
				pipePollDeferred.Add(uint64(len(pending) - n))
			}
			for _, name := range pending[:n] {
				c.emitPipe(ctx, name)
			}
			pending = append(pending[:0:0], pending[n:]...)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *ETWPipeCollector) emitPipe(ctx context.Context, name string) {
	// The creator is unknown to a listing: PID 0 and no image. The shipped
	// severity-9 rule selects on PipeName only.
	batch := collector.BuildNamedPipeEvent(c.agentID, collector.NamedPipePayload(name, "", 0))
	if batch == nil {
		return
	}
	err := c.sender.SendEvents(ctx, batch)
	if err == nil {
		pipePollEmitted.Add(1)
	} else {
		// The sender buffers offline; a failure here is already counted there.
		slog.Debug("[pipe_created] イベント送信失敗", "error", err)
	}
}
