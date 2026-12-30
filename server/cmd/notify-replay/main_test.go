package main

import (
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/detection"
)

// **psql -qAt の出力を、題に | が入っていても読めること。**
//
// psql は | を区切りに使い、値を引用しません。題の | を区切りと読むと列が
// ずれ、重大度の列に MITRE の値が入って読み込みが止まるか、黙って別の
// 鍵で群を切ることになります。
func TestFromCSVReadsPsqlOutputWithPipesInTitles(t *testing.T) {
	in := strings.Join([]string{
		"SOCチーム Slack|2026-10-01T03:53:22.000000Z|a1|ag1|[Sigma] EDR Agent Binary Modified|sigma|T1562.001|10|e1 e2|2026-10-01T03:53:21.000000Z|f|alert_id",
		"SOCチーム Slack|2026-10-02T10:00:01.000000Z|a2|ag2|[Sigma] A | B | C|sigma||8||2026-10-02T10:00:00.000000Z|t|title_time",
		"SOCチーム Slack|2026-10-03T00:00:00.000000Z||||||0|||f|",
	}, "\n")
	got, err := fromCSV(strings.NewReader(in))
	if err != nil {
		t.Fatalf("fromCSV: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("%d 行（want 3）", len(got))
	}
	if got[0].Severity != 10 || got[0].MITRETech != "T1562.001" || len(got[0].EventIDs) != 2 || got[0].Merged {
		t.Errorf("1 行目 = %+v", got[0])
	}
	if got[0].LinkedBy != "alert_id" {
		t.Errorf("1 行目の結び付け = %q", got[0].LinkedBy)
	}
	if got[1].Title != "[Sigma] A | B | C" || got[1].Severity != 8 || !got[1].Merged || got[1].LinkedBy != "title_time" {
		t.Errorf("題に | が入った行 = %+v", got[1])
	}
	if got[2].AlertID != "" || !got[2].CreatedAt.IsZero() {
		t.Errorf("アラート起因でない行 = %+v", got[2])
	}
}

// **列の数が合わない行は、黙って読み飛ばさずに止めること。**
func TestFromCSVRejectsShortRows(t *testing.T) {
	// 結び付けの列だけが欠けた行（他の列はすべて読める値）。
	// 古い -print-sql の出力がこの形になる。
	row := "c|2026-10-01T00:00:00Z|a1|ag1|[Sigma] t|sigma|T1|5|e1|2026-10-01T00:00:00Z|f"
	if _, err := fromCSV(strings.NewReader(row)); err == nil ||
		!strings.Contains(err.Error(), "列が 11 本") {
		t.Errorf("列が 11 本の行の扱い = %v。**列数で止めること**（ずれた列を読むと"+
			"見積もりが黙って変わります）", err)
	}
}

// **1 件も結び付かなかったら止めること。**
//
// 2026-10-06 の実データ（09-28〜10-04, 901 通）は alert_id を持たず、
// 全部が素通りして「減少 0.0%」が出た。結び付かないことと減らないことが
// 同じ表になるので、表を出す前に止める。
func TestReplayStopsWhenNothingIsLinked(t *testing.T) {
	from := time.Date(2026, 9, 28, 0, 0, 0, 0, time.UTC)
	unlinked := []detection.NotifyReplaySend{
		{Channel: "c", SentAt: from.Add(time.Hour)},
		{Channel: "c", SentAt: from.Add(2 * time.Hour)},
	}
	if err := coverageOf(unlinked, from).check(); err == nil {
		t.Error("結び付きが 0 件なのに再生を続けています。「減少 0%」が見積もりに見えます")
	}

	linked := append(unlinked, detection.NotifyReplaySend{
		Channel: "c", SentAt: from.Add(3 * time.Hour), AlertID: "a", LinkedBy: "title_time",
	})
	c := coverageOf(linked, from)
	if err := c.check(); err != nil {
		t.Errorf("1 件でも結び付けば止めないこと: %v", err)
	}
	if c.total != 3 || c.byTitleTime != 1 {
		t.Errorf("coverage = %+v", c)
	}

	// 窓の前（群を作るためだけの分）は数えない。
	early := []detection.NotifyReplaySend{{Channel: "c", SentAt: from.Add(-time.Minute), AlertID: "a", LinkedBy: "alert_id"}}
	if got := coverageOf(append(early, unlinked...), from); got.byAlertID != 0 || got.total != 2 {
		t.Errorf("窓の前を数えています: %+v", got)
	}
}
