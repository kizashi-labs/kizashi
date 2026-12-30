//go:build !windows

package main

import "context"

// startKillAudit is a no-op off Windows: the terminate-audit sensor is ETW-only.
func startKillAudit(context.Context) {}
