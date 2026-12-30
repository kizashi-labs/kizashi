//go:build !windows

package main

// disablePlatformFileActor is a no-op off Windows: the file-actor shelf is fed by
// the Windows ETW Kernel-File session and has no counterpart on other platforms.
func disablePlatformFileActor() {}
