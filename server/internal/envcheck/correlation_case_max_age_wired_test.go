package envcheck

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ★**上限が設定で変えられることを、配線の側で固定する。**
//
// `CorrelationEngine.SetCaseMaxAge` の挙動は
// `internal/detection/correlation_case_reuse_integration_test.go` が実 DB で
// 測る。しかしあの試験はエンジンを**直接**組み立てるので、
// `cmd/detection/main.go` の配線を外しても緑のままだった（変異で確認）。
//
// 配線が外れると `CORRELATION_CASE_MAX_AGE_DAYS` は**黙って無視される**。
// 運用者から見ると「設定したのに効かない」で、この repo が何度も踏んでいる型
// （台帳 P4-26: compose が渡していない環境変数 18 件、`.golangci.yml` の
// 検査が 10 本中 1 本しか見ていなかった件）と同じ。**効かない設定は、
// 設定し忘れと区別がつかない。**
//
// 走査するのは `srcscan.Code`（注記と空行を落とした実コード）。素の
// `strings.Contains(全文, …)` だと、**注記に同じ名前があれば満たされる**
// 検査になる（台帳 P4-22）。
func TestTheCorrelationCaseMaxAgeIsWiredFromTheEnvironment(t *testing.T) {
	root := repoRoot(t)
	code, err := srcscan.ReadCode(filepath.Join(root, "server", "cmd", "detection", "main.go"))
	if err != nil {
		t.Fatalf("cmd/detection/main.go: %v", err)
	}

	// 1 行の中で結びついていることを見る。**「名前がどこかにある」では
	// 足りない** —— 読んだ値を渡さずにログへ出すだけでも、名前は現れる。
	var readsEnv, callsSetter bool
	for l := range strings.SplitSeq(code, "\n") {
		if strings.Contains(l, "CORRELATION_CASE_MAX_AGE_DAYS") && strings.Contains(l, "getEnvInt") {
			readsEnv = true
		}
		// 読んだ値を渡していること（定数を渡す形では満たされない）。
		if strings.Contains(l, "SetCaseMaxAge(") && strings.Contains(l, "corrCaseMaxAgeDays") {
			callsSetter = true
		}
	}

	if !readsEnv {
		t.Error("cmd/detection/main.go が CORRELATION_CASE_MAX_AGE_DAYS を getEnvInt で読んでいない。" +
			"読まないと、相関ケースを再利用し続ける上限は既定に固定される")
	}
	if !callsSetter {
		t.Error("cmd/detection/main.go が、読んだ値を SetCaseMaxAge に渡していない。" +
			"環境変数が黙って無視されるので、「設定したのに効かない」になる")
	}

	// 2. ★**どの値で動いているかをログに出すこと。**
	//
	// 「窓を跨ぐと別件になる」が 1 端末 226 件の原因だったので、後から
	// 「どの上限で動いていたのか」を読めることが要る。起動ログは
	// 検証 EC2 で `docker logs` から読める唯一の手がかりである。
	if !strings.Contains(code, `"case_max_age_days"`) {
		t.Error("起動ログに case_max_age_days が出ていない。" +
			"値を読めないと、積み上がりを見たときに上限の設定を測り直せない")
	}
}
