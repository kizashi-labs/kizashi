package store

import (
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// サーバの UnsupervisedPrefix がエージェントの書き出しと一致していること。
//
// 両者は別モジュールなので定数を共有できない。**片方だけ文言を変えると、
// 監督者の居ない端末が黙って「据え付けに失敗」へ数え直される**（集計は
// starts_with で見分けている）。この repo が何度も踏んだ「同じ事実が 2 か所に
// あって片方が置き去りになる」型なので、ここで突き合わせる。
func TestUnsupervisedPrefixMatchesAgent(t *testing.T) {
	// 注記を落として読む（srcscan）。**読めなければ落とす** —— 以前は Skip して
	// ok を返していたが、それは「検査していない」であって緑ではない（台帳 P4-22）。
	code, err := srcscan.ReadCode("../../../agent/internal/updater/watchdog_report.go")
	if err != nil {
		t.Fatalf("エージェントのソースを読めません: %v", err)
	}
	want := "const UnsupervisedPrefix = " + strconv.Quote(UnsupervisedPrefix)
	if !strings.Contains(code, want) {
		t.Errorf("agent/internal/updater/watchdog_report.go に %s がありません。両側の文言を揃えてください", want)
	}
}

// PackageManagedPrefix も同じ（台帳 P1-13）。片方だけ変えると、パッケージで入れた
// 端末が「据え付けに失敗」へ数え直される。
func TestPackageManagedPrefixMatchesAgent(t *testing.T) {
	// 注記を落として読む（srcscan）。注記に同じ文字列があっても満たされないように。
	code, err := srcscan.ReadCode("../../../agent/internal/updater/packaged.go")
	if err != nil {
		t.Fatalf("エージェントのソースを読めません: %v", err)
	}
	want := "const PackageManagedPrefix = " + strconv.Quote(PackageManagedPrefix)
	if !strings.Contains(code, want) {
		t.Errorf("agent/internal/updater/packaged.go に %s がありません。両側の文言を揃えてください", want)
	}
}
