package collector

import (
	"strings"
	"testing"
)

func TestCompleteCommandLine(t *testing.T) {
	// 実測の形: PowerShell の棚卸しスクリプトが 512 文字で切れていた。
	full := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe "Start-Sleep -Seconds 8 # PAD` +
		strings.Repeat("x", 1100) + ` END"`
	etw := full[:ETWCommandLineCap]

	if got := CompleteCommandLine(etw, full); got != full {
		t.Errorf("512 で切れた ETW の値を PEB の全文で補わない（len=%d）", len(got))
	}

	// 短い値は ETW のまま（PEB に何が入っていても）。
	short := `powershell.exe -NoProfile -Command Get-Date`
	if got := CompleteCommandLine(short, short+" ; evil"); got != short {
		t.Errorf("上限に届いていない ETW の値を PEB で上書きした: %q", got)
	}

	// PEB が書き換えられている（先頭がカーネルの記録と違う）なら ETW を残す。
	spoofed := `C:\Windows\System32\notepad.exe ` + strings.Repeat("y", 1000)
	if got := CompleteCommandLine(etw, spoofed); got != etw {
		t.Error("先頭が食い違う PEB を信じた（コマンドラインの偽装を通す）")
	}

	// PEB が読めない（終了済み・権限不足）なら ETW のまま。
	if got := CompleteCommandLine(etw, ""); got != etw {
		t.Error("PEB が空なのに ETW の値を失った")
	}

	// ETW が空なら PEB（従来の振る舞い）。
	if got := CompleteCommandLine("", short); got != short {
		t.Error("ETW が空のとき PEB を使わない")
	}

	// 上限の判定は UTF-16 の単位で数える（日本語のパスは 1 文字 1 単位、絵文字は 2 単位）。
	jp := strings.Repeat("あ", ETWCommandLineCap)
	if !MayBeETWTruncated(jp) {
		t.Error("日本語 512 文字を上限に届いたと見なさない")
	}
	if MayBeETWTruncated(strings.Repeat("あ", ETWCommandLineCap-1)) {
		t.Error("511 文字を上限に届いたと見なした")
	}
}
