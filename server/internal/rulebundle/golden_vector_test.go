package rulebundle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 版の計算が固定ベクタと一致すること。
//
// 端末側（agent/internal/rulebundle）は**別モジュール**で、同じ計算を
// 別に実装しています。片方だけが変わると、端末は正しいバンドルを
// 「版が違う」として捨て、**しかも取りに来続けます**（画面上は配っている
// ように見える）。両側が同じベクタで自分を検査します。
//
// ベクタを変えるときは、**両方の検査が同時に赤くなること**を確かめること。
func TestVersionMatchesTheGoldenVector(t *testing.T) {
	path := filepath.Join("..", "..", "..", "proto", "rulebundle", "golden_vector.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("固定ベクタを読めません（%s）: %v", path, err)
	}
	var v struct {
		SchemaVersion int    `json:"schema_version"`
		Expected      string `json:"expected_version"`
		Marshalled    string `json:"expected_marshalled"`
		Input         struct {
			GeneratedAt string `json:"generated_at"`
			Rules       []Rule `json:"rules_in_input_order"`
		} `json:"input"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("固定ベクタを読めません: %v", err)
	}
	if len(v.Input.Rules) == 0 || v.Expected == "" || v.Marshalled == "" {
		t.Fatal("固定ベクタが空です。**走査が届いていない緑**です")
	}
	if v.SchemaVersion != SchemaVersion {
		t.Fatalf("schema_version がずれています: ベクタ %d / サーバ %d", v.SchemaVersion, SchemaVersion)
	}

	gen, err := time.Parse(time.RFC3339, v.Input.GeneratedAt)
	if err != nil {
		t.Fatalf("generated_at を読めません: %v", err)
	}
	built, err := Build(v.Input.Rules, gen)
	if err != nil {
		t.Fatalf("組み立てられません: %v", err)
	}
	if built.Version != v.Expected {
		t.Fatalf("**版の計算が固定ベクタと違います。** 端末側と食い違い、"+
			"正しいバンドルが捨てられます。\n  サーバ: %s\n  ベクタ: %s", built.Version, v.Expected)
	}
	raw, err := built.Marshal()
	if err != nil {
		t.Fatalf("書き出せません: %v", err)
	}
	if string(raw) != v.Marshalled {
		t.Fatalf("**署名する列がベクタと違います。** 端末の検証だけが落ちます。\n"+
			"  サーバ: %s\n  ベクタ: %s", string(raw), v.Marshalled)
	}
}
