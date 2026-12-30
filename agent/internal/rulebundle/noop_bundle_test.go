package rulebundle

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/edr-platform/agent/internal/scanner"
)

// 台帳 P4-21「全ルールを外す手段が無い」の代わりの手順を押さえる。
//
// 端末は 0 本の一式を断る（TestAnEmptyBundleIsNotApplied）。取得や組み立ての
// 失敗で検知が黙って止まるのを防ぐためで、これは外さない。代わりに
// **何にも一致しない 1 本だけ**の一式を公開すれば、端末は受け取り、前の
// ルールは全部外れる（docs/ops/YARAルールの公開手順.md「全部外したいとき」）。
//
// ★この端末の走査器は libyara ではなく自前の実装なので、`condition: false` を
// 読めなければ「未評価」になるか、最悪「常に真」として全ファイルに一致する
// （2026-12-06 に 18 本でそれが起きた。scanner/yara_always_true_test.go）。
// 手順として書く前に、ここで本物の走査器に通して確かめる。

const noopRuleName = "kizashi_noop"
const noopRule = "rule kizashi_noop { condition: false }"

// 試料: 空・短い文字列・PE の頭・前の一式に一致する文字列・少し大きい塊。
func noopSamples() map[string][]byte {
	big := make([]byte, 64*1024)
	for i := range big {
		big[i] = byte(i * 31)
	}
	return map[string][]byte{
		"空":          {},
		"短い":         []byte("x"),
		"MZ":         append([]byte("MZ\x90\x00"), make([]byte, 60)...),
		"前の一式に一致する物": []byte("prefix needle suffix"),
		"64KiB":      big,
	}
}

func TestANoopBundleIsAppliedAndRemovesEveryPreviousRule(t *testing.T) {
	ys := scanner.NewYARAScanner()

	// 1. 前の一式（2 本）を入れて、効いていることを先に見る。
	//    効いていないまま始めると、「外れた」の判定が空振りでも緑になる。
	before := []Rule{
		{Name: "old_needle", Content: `rule old_needle { strings: $a = "needle" condition: $a }`, Severity: "high"},
		{Name: "old_always", Content: `rule old_always { condition: true }`, Severity: "low"},
	}
	if err := AllRules(ys).ApplyBundle(&Bundle{YARA: before}); err != nil {
		t.Fatalf("前の一式を入れられません: %v", err)
	}
	if got := len(ys.ScanBytes([]byte("prefix needle suffix"))); got != 2 {
		t.Fatalf("前提が崩れています。前の一式が 2 本とも一致しません（%d 本）", got)
	}

	// 2. 何にも一致しない 1 本の一式を、本物の受け取り口（Client.Sync）から入れる。
	//    署名は検証の差し替え口で通す（本物の秘密鍵は手元に無い。
	//    TestAnEmptyBundleIsNotApplied と同じ形）。
	rules := []Rule{{Name: noopRuleName, Content: noopRule, Severity: "low"}}
	ver, err := ComputeVersion(rules)
	if err != nil {
		t.Fatalf("版: %v", err)
	}
	raw, err := json.Marshal(Bundle{SchemaVersion: SchemaVersion, Version: ver, GeneratedAt: "2026-01-01T00:00:00Z", YARA: rules})
	if err != nil {
		t.Fatal(err)
	}
	srv := serve(t, raw, "unused", ver, http.StatusOK)
	defer srv.Close()
	c := &Client{ServerURL: srv.URL, AgentID: "a1", StateDir: t.TempDir(),
		verify: func(raw []byte, _, _ string) (*Bundle, error) {
			var b Bundle
			if err := json.Unmarshal(raw, &b); err != nil {
				return nil, err
			}
			return &b, nil
		}}
	if err := c.Sync(context.Background(), ver, AllRules(ys)); err != nil {
		t.Fatalf("**何にも一致しない 1 本の一式を断りました。** 全部外す手順が成り立ちません: %v", err)
	}
	if c.CurrentVersion() != ver {
		t.Fatalf("入れたのに版を名乗りません: %q", c.CurrentVersion())
	}

	// 3. 読み込めたのは 1 本だけで、未評価に回っていない。
	if got := ys.RuleCount(); got != 1 {
		t.Fatalf("読み込んだ本数が %d 本です（1 本のはず）。前のルールが残っているか、noop を読めていません", got)
	}
	if sk := ys.Skipped(); len(sk) != 0 {
		t.Fatalf("**`condition: false` を未評価にしました**: %+v", sk)
	}

	// 4. 何にも一致しない（前の一式に一致した物にも）。
	for name, data := range noopSamples() {
		if hits := ys.ScanBytes(data); len(hits) != 0 {
			t.Errorf("%s に一致しました（**全ファイルに一致する形になっています**）: %+v", name, hits)
		}
	}
}
