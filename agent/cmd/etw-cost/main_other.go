//go:build !windows

// etw-cost is a Windows-only measurement harness for the cost of the
// Microsoft-Windows-Kernel-File subscription in pipe_etw.go. On other platforms
// it is a no-op so the module still cross-builds.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "etw-cost only runs on Windows (ETW Kernel-File subscription).")
	os.Exit(2)
}
