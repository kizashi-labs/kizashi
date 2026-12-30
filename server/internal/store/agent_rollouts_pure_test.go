package store_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

func TestAgentRolloutAllows(t *testing.T) {
	canary := &store.AgentRollout{Stage: store.RolloutCanary, CanaryHosts: []string{"win-endpoint-02", "ip-10-0-0-11"}}
	for _, tc := range []struct {
		r    *store.AgentRollout
		host string
		want bool
	}{
		{canary, "WIN-ENDPOINT-02", true}, // 端末は大文字で名乗る
		{canary, " ip-10-0-0-11 ", true},
		{canary, "ip-10-0-0-10", false},
		{canary, "", false},
		{&store.AgentRollout{Stage: store.RolloutAll}, "anything", true},
		{&store.AgentRollout{Stage: store.RolloutHalted, CanaryHosts: []string{"a"}}, "a", false},
		// 読めなかった（nil）は「配らない」。呼び出し側は 503 にする
		{nil, "a", false},
		// 知らない段は配らない
		{&store.AgentRollout{Stage: "paused", CanaryHosts: []string{"a"}}, "a", false},
	} {
		if got := tc.r.Allows(tc.host); got != tc.want {
			t.Errorf("%+v.Allows(%q) = %v, want %v", tc.r, tc.host, got, tc.want)
		}
	}
}

func TestParseRolloutHosts(t *testing.T) {
	got := store.ParseRolloutHosts(" B ,a,, a ,WIN-X")
	want := []string{"a", "b", "win-x"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := store.ParseRolloutHosts(""); len(got) != 0 {
		t.Fatalf("空の環境変数からカナリアが出てきました: %v", got)
	}
}

// リソース圧迫の題の末尾は、空でも他の種類と重なってもいけない。
//
// ★**空にすると、カナリアのゲートが黙って無効になる。** ゲートは
// `title NOT LIKE '%' || $3` で除くので、空文字列だと全ての健全性アラートが
// 除外され、件数がいつも 0 になり、**どんな壊れた版も自動で全台へ出る**。
// 止まらなくなったことはどこにも赤く出ないので、ここで見ている。
func TestAgentHealthResourceTitleSuffixCannotDisableTheGate(t *testing.T) {
	s := store.AgentHealthResourceTitleSuffix
	if s == "" {
		t.Fatal("空です。NOT LIKE '%' || '' は全ての題に当たるので、" +
			"健全性アラートが全部除外され、壊れた版が自動で全台へ出ます")
	}
	// `%` や `_` は LIKE のメタ文字。末尾に入ると意図より広く当たる。
	for _, meta := range []string{"%", "_", "\\"} {
		if strings.Contains(s, meta) {
			t.Errorf("末尾に LIKE のメタ文字 %q が入っています（%q）。"+
				"意図より広い題に当たって、除外しすぎます", meta, s)
		}
	}
	// 他の種類と重なると、残したい信号まで除外してしまう。
	// （センサー降格・メトリクス未着・ハートビート未着は数え続けること）
	for _, other := range []string{
		" センサー降格（検知能力低下）",
		" メトリクス未着",
		" ヘルス警告", // ハートビート未着が使っている題の末尾
	} {
		if strings.HasSuffix(other, s) {
			t.Errorf("%q が %q で終わっています。これを除くと、"+
				"エージェントが壊れた信号までゲートから消えます", other, s)
		}
	}
}
