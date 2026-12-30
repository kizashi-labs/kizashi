package detection

import (
	"testing"
	"time"
)

// 画面が「2時間前の活動」を「たった今」と出していた件の回帰。
//
// alerts には created_at (行を書いた時刻) しか無く、検知が滞留すると
// 表示が実態からずれる。実測 (検証EC2 2026-09-11、直近6時間の300件):
// 81.3% は 1 分未満だが 16.7% が 1〜4 時間ずれていた。
//
// ここで押さえるのは「取れないときに現在時刻で埋めない」こと。
// 埋めると「発生時刻を知らない」が「たった今起きた」に化け、列を
// 増やしただけで同じ嘘をつくことになる。
func TestEventTimeFrom_DoesNotInventATimestamp(t *testing.T) {
	for _, tc := range []struct {
		name string
		flat map[string]interface{}
	}{
		{"nil マップ", nil},
		{"キーが無い", map[string]interface{}{"agent_id": "a"}},
		{"空文字", map[string]interface{}{"timestamp": ""}},
		{"解釈できない文字列", map[string]interface{}{"timestamp": "昨日"}},
		{"ゼロ値の time.Time", map[string]interface{}{"timestamp": time.Time{}}},
		{"数値 (想定外の型)", map[string]interface{}{"timestamp": 1757000000}},
	} {
		if got := eventTimeFrom(tc.flat); got != nil {
			t.Errorf("%s: %v を返しました。取れないときは nil でなければなりません"+
				"（現在時刻で埋めると『知らない』が『たった今』に化けます）", tc.name, *got)
		}
	}
}

// envelope は JSON から map に読むので、timestamp は time.Time ではなく
// RFC3339 の **文字列**で届く。ここを time.Time だと思い込むと、
// 型アサーションが常に外れて全件 nil になり、列は永久に NULL のままになる。
func TestEventTimeFrom_ParsesTheWireFormat(t *testing.T) {
	want := time.Date(2026, 9, 11, 4, 5, 6, 0, time.UTC)

	for _, tc := range []struct {
		name string
		v    interface{}
	}{
		{"RFC3339 文字列", "2026-09-11T04:05:06Z"},
		{"RFC3339Nano 文字列", "2026-09-11T04:05:06.000000000Z"},
		{"time.Time", want},
	} {
		got := eventTimeFrom(map[string]interface{}{"timestamp": tc.v})
		if got == nil {
			t.Errorf("%s: nil を返しました（列が永久に NULL になります）", tc.name)
			continue
		}
		if !got.Equal(want) {
			t.Errorf("%s: %v, want %v", tc.name, *got, want)
		}
	}
}

// EventTime() は検知器の採点用に現在時刻へフォールバックする。
// **保存ではそれを使ってはいけない。** 区別を保つ。
func TestEnvelopeEventTime_NilWhenProducerSentNoTimestamp(t *testing.T) {
	e := &EventEnvelope{}

	if got := envelopeEventTime(e); got != nil {
		t.Errorf("時刻が無いのに %v を返しました。保存では nil でなければなりません", *got)
	}

	// 前提の確認: EventTime() の方は現在時刻に落ちる（採点用なので正しい）。
	// ここが nil を返すようになったら、この 2 つを分けた理由が消えている。
	if scoring := e.EventTime(); scoring.IsZero() {
		t.Fatal("前提が崩れています: EventTime() は採点用に現在時刻へ落ちるはずです")
	}

	ts := time.Date(2026, 9, 11, 1, 2, 3, 0, time.UTC)
	e.Timestamp = ts
	got := envelopeEventTime(e)
	if got == nil || !got.Equal(ts) {
		t.Errorf("時刻があるのに引き継げていません: %v", got)
	}
}

// ingestion は evt.GetTimestamp().AsTime() を envelope に載せる。
// **protobuf の Timestamp が nil のとき AsTime() はゼロ値ではなく
// Unix epoch (1970-01-01T00:00:00Z) を返す。** IsZero() では弾けない。
//
// これを保存すると画面の経過時間が 56 年になり、AlertAge は最も重い色
// (72 時間超) で出す —— 時刻を送らない producer のアラートが全部
// 最優先に化ける。実装の初版はこれを素通ししていた。
func TestEventTimeFrom_RejectsUnixEpoch(t *testing.T) {
	epoch := time.Unix(0, 0).UTC()

	// 前提の確認: epoch は IsZero() では弾けない。ここが true になったら
	// この検査の存在理由が消えている。
	if epoch.IsZero() {
		t.Fatal("前提が崩れています: Unix epoch が IsZero() で弾けるなら、この防御は不要です")
	}

	for _, tc := range []struct {
		name string
		v    interface{}
	}{
		{"epoch の time.Time", epoch},
		{"epoch の文字列", "1970-01-01T00:00:00Z"},
		{"1999 年", "1999-12-31T23:59:59Z"},
	} {
		if got := eventTimeFrom(map[string]interface{}{"timestamp": tc.v}); got != nil {
			t.Errorf("%s: %v を返しました。ありえない時刻は nil でなければなりません"+
				"（保存すると経過時間が数十年になり、最優先の色で出ます）", tc.name, *got)
		}
	}
}

// 端末の時計が進んでいると未来の時刻が来る。保存すると経過時間が負に
// なり、バッジは常に「<1h」で固定される（＝古くならない）。
func TestEventTimeFrom_RejectsFarFuture(t *testing.T) {
	far := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	if got := eventTimeFrom(map[string]interface{}{"timestamp": far}); got != nil {
		t.Errorf("48時間先を受け入れました: %v", *got)
	}

	// わずかな時計ずれは許す。ここまで弾くと正常なイベントを捨てる。
	near := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
	if got := eventTimeFrom(map[string]interface{}{"timestamp": near}); got == nil {
		t.Error("5分先を弾きました。わずかな時計ずれは許容すべきです")
	}
}

// envelopeEventTime も同じ防御を通ること。detect 側だけ素通しでは
// 意味がない（遅れが大きいのはむしろこちらの経路）。
func TestEnvelopeEventTime_RejectsUnixEpoch(t *testing.T) {
	e := &EventEnvelope{Timestamp: time.Unix(0, 0).UTC()}
	if got := envelopeEventTime(e); got != nil {
		t.Errorf("detect 側が epoch を受け入れました: %v", *got)
	}
}
