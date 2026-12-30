package detection

import (
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ★**「日数」という名前の列に、標本数を書かないこと。**
//
// 121 が作った `ueba_baselines.sample_days` は `INT NOT NULL DEFAULT 30` で、
// 書き手は Welford の標本数（SampleN）を sample_days と sample_count の
// **両方に同じ値で**入れていた。ベースラインの計算に「日」という概念は無い。
//
// **実測 (2026-11-23、検証 EC2)**: 138 行すべてで両列が一致。
// `process_exec_count` は最大 118,445、`network_bytes` は 3,032,392 で、
// 「日数」として読むと 324 年・8,300 年になる。画面には出ていないが
// `GET /api/v1/ueba/baselines` が `sample_days` として返していた。
//
// ★**注記では満たせない検査にする**ため `srcscan.ReadCode` を通す
// （この注記自体に sample_days と書いてあるので、素の Contains だと通る）。
func TestBaselineUpsertDoesNotWriteSampleDays(t *testing.T) {
	code, err := srcscan.ReadCode("anomaly_detector.go")
	if err != nil {
		t.Fatalf("読めません: %v", err)
	}
	if strings.Contains(code, "sample_days") {
		t.Error("ベースラインの保存が sample_days に書いています。" +
			"中身は標本数で日数ではありません（migration 563）。sample_count だけに書いてください")
	}
	// 相手役: 標本数の列には書いていること。両方消えたら「書かない」だけが
	// 通ってしまい、標本数そのものが保存されなくなる。
	if !strings.Contains(code, "sample_count") {
		t.Error("sample_count にも書いていません。標本数が保存されません")
	}
}
