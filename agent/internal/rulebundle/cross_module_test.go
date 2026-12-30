package rulebundle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// サーバと端末は**別モジュール**なので、ルールバンドルの実装が 2 つあります。
// 片方だけが変わると、端末は正しいバンドルを「版が違う」「署名が違う」として
// 捨て、**しかも取りに来続けます**（画面上は配っているように見える）。
//
// ここはその 2 点を留めます。どちらも import ではなくファイルを読んで
// 比べます —— import できないのがそもそもの前提なので。

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	// agent/internal/rulebundle → リポジトリのルート
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "proto", "rulebundle", "golden_vector.json")); err != nil {
		t.Fatalf("リポジトリのルートを見つけられません（%s）: %v", root, err)
	}
	return root
}

// **埋め込んだ公開鍵がサーバ側と同じであること。**
//
// 違うと、正しく署名されたバンドルが端末で 1 つも通りません。
func TestEmbeddedKeyMatchesTheServer(t *testing.T) {
	path := filepath.Join(repoRoot(t), "server", "internal", "rulebundle", "signing_key.go")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("サーバ側の鍵を読めません（%s）: %v", path, err)
	}
	serverPEM := extractPEM(string(b))
	if serverPEM == "" {
		t.Fatal("サーバ側から PUBLIC KEY を取り出せません。**走査が届いていない緑**です")
	}
	if norm(serverPEM) != norm(RulesPublicKeyPEM) {
		t.Fatalf("**端末の公開鍵がサーバ側と違います。** 正しく署名された"+
			"バンドルが 1 つも通りません。\n  端末: %.60s…\n  サーバ: %.60s…",
			norm(RulesPublicKeyPEM), norm(serverPEM))
	}
	// 更新物の鍵を流用していないこと。
	vs := filepath.Join(repoRoot(t), "agent", "internal", "vendorsig", "verify.go")
	vb, err := os.ReadFile(vs)
	if err != nil {
		t.Fatalf("vendorsig を読めません: %v", err)
	}
	if vendorPEM := extractPEM(string(vb)); vendorPEM != "" && norm(vendorPEM) == norm(RulesPublicKeyPEM) {
		t.Fatal("**更新物の鍵をルールバンドルに流用しています。** " +
			"ルールを公開する権限が、任意のバイナリに署名する権限になります")
	}
}

// **版の計算がサーバ側と一致すること。**
//
// proto/rulebundle/golden_vector.json はサーバの実装が出した値です。
// 端末側の ComputeVersion が同じ値を出さなければ、版が永久に食い違います。
func TestVersionMatchesTheGoldenVector(t *testing.T) {
	path := filepath.Join(repoRoot(t), "proto", "rulebundle", "golden_vector.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("固定ベクタを読めません: %v", err)
	}
	var v struct {
		SchemaVersion int    `json:"schema_version"`
		Expected      string `json:"expected_version"`
		Input         struct {
			Rules []Rule `json:"rules_in_input_order"`
		} `json:"input"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("固定ベクタを読めません: %v", err)
	}
	if len(v.Input.Rules) == 0 || v.Expected == "" {
		t.Fatal("固定ベクタが空です。**走査が届いていない緑**です")
	}
	if v.SchemaVersion != SchemaVersion {
		t.Fatalf("schema_version がずれています: ベクタ %d / 端末 %d", v.SchemaVersion, SchemaVersion)
	}
	got, err := ComputeVersion(v.Input.Rules)
	if err != nil {
		t.Fatalf("版を計算できません: %v", err)
	}
	if got != v.Expected {
		t.Fatalf("**版の計算がサーバ側と違います。** 端末は正しいバンドルを"+
			"「版が違う」として捨て、取りに来続けます。\n  端末: %s\n  期待: %s", got, v.Expected)
	}
}

func extractPEM(src string) string {
	i := strings.Index(src, "-----BEGIN PUBLIC KEY-----")
	if i < 0 {
		return ""
	}
	j := strings.Index(src[i:], "-----END PUBLIC KEY-----")
	if j < 0 {
		return ""
	}
	return src[i : i+j+len("-----END PUBLIC KEY-----")]
}

func norm(pem string) string {
	return strings.Join(strings.Fields(pem), "")
}
