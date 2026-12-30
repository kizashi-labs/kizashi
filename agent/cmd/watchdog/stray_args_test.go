package main

import (
	"os"
	"strings"
	"testing"
)

// main が知らない引数を、PID ファイル・ログ・監督を始める前に拒むこと
// （internal/cliargs）。
func TestMainRejectsStrayArgumentsBeforeStarting(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	main := src[strings.Index(src, "func main() {"):]
	parse := strings.Index(main, "flag.Parse()")
	reject := strings.Index(main, `cliargs.Reject("edr-watchdog", flag.Args()`)
	if parse < 0 || reject < 0 || reject < parse {
		t.Fatal("main が flag.Parse の後で cliargs.Reject を呼んでいません")
	}
	for _, later := range []string{"setupFileLogger(", "writePID(", "runSupervisor(", "startService"} {
		if i := strings.Index(main, later); i >= 0 && i < reject {
			t.Errorf("%s が cliargs.Reject より前にあります", later)
		}
	}
}
