//go:build !windows

package main

import (
	"fmt"
	"os"
)

// announceLogSetup says, outside the log file, where the log is going.
//
// Unix では stderr が systemd / launchd に拾われる（出荷している unit は
// `StandardError=append:…/watchdog.log`）ので、そこへ 1 行出せば届きます。
// **ログの書き先が決まらなかったことを、その書き先で報せることはできません。**
func announceLogSetup(msg string) {
	fmt.Fprintln(os.Stderr, "[watchdog] "+msg)
}
