package main

import (
	"os"
	"regexp"
	"testing"
)

// detect 側のアラートは detection.StoredAlert で組み立てられ、
// storeAdapter.SaveAlert が store.StoredAlert へ**フィールドを1つずつ
// 手で写して**保存する。この写しから漏れた値は、例外も警告も出さずに
// 列が NULL のまま残る。
//
// この repo では同じ型の事故が繰り返されている（#647 で所有権が移った
// のに後段の結線が移らず、抑制・通知履歴・通知本体で 3 連発）。
//
// event_time が漏れると:
//
//	・列は NULL のまま
//	・画面は「発生時刻を知らない」と解釈して検知時刻に落ちる
//	・つまり**直す前と同じ表示のまま、直したつもりになる**
//
// ソースを読んで写しの存在を確かめる。実行時の検査では、この経路を
// 通すのに DB と NATS が要り、CI では丸ごと skip されて緑になる。
func TestSaveAlertAdapter_CarriesEventTime(t *testing.T) {
	src, err := os.ReadFile("adapter.go")
	if err != nil {
		t.Fatalf("adapter.go を読めません: %v", err)
	}

	body := saveAlertBody(t, string(src))

	if !regexp.MustCompile(`sa\.EventTime\s*=\s*alert\.EventTime`).MatchString(body) {
		t.Error("SaveAlert が event_time を写していません。" +
			"detection.StoredAlert.EventTime を store.StoredAlert.EventTime へ引き継がないと、" +
			"列は NULL のままになり、画面は検知時刻に落ちます（直す前と同じ表示になります）")
	}

	// 前提の確認: 写しを確かめる対象がそもそも「手で1つずつ写す」形で
	// あること。構造体ごと代入する形に変わったなら、この検査は不要に
	// なるので、そのときはここが落ちて書き換えを促す。
	if !regexp.MustCompile(`sa\.EventIDs\s*=\s*alert\.EventIDs`).MatchString(body) {
		t.Fatal("前提が崩れています: SaveAlert がフィールドを手で写す形ではなくなっています。" +
			"この検査の書き換えが要ります")
	}
}

// saveAlertBody は SaveAlert の本体を切り出す。次の func までを本体とみなす。
func saveAlertBody(t *testing.T, src string) string {
	t.Helper()
	start := regexp.MustCompile(`func \(a \*storeAdapter\) SaveAlert\(`).FindStringIndex(src)
	if start == nil {
		t.Fatal("SaveAlert が見つかりません（改名されたなら検査の更新が要ります）")
	}
	rest := src[start[1]:]
	if end := regexp.MustCompile(`\nfunc `).FindStringIndex(rest); end != nil {
		return rest[:end[0]]
	}
	return rest
}
