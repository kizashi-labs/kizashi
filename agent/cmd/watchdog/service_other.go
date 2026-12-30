//go:build !windows

package main

// startWindowsServiceIfNeeded is a no-op outside Windows. Linux and macOS
// supervise the watchdog with systemd / launchd, which need no in-process
// registration.
func startWindowsServiceIfNeeded(_ func()) error { return nil }
