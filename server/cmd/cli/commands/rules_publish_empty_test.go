package commands

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/rulebundle"

	"github.com/edr-platform/server/internal/srcscan"
)

// 署名の通った**空のバンドル**は、配布の口から見れば完全に正当です
// （版も計算でき、200 で配られる）。端末は 0 本の一式を断って前の一式を
// 使い続けるので、**公開したつもりの変更が届きません**。0 本の多くは取得の
// 失敗なので、公開の手前で止めて人に確かめさせる。

func testPriv(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("鍵を作れません: %v", err)
	}
	return k
}

func someRules() []rulebundle.Rule {
	return []rulebundle.Rule{{Name: "A", Content: "rule A {}", Severity: "high"}}
}

// **0 本は断り、ファイルを 1 つも書かないこと。**
func TestPublishRefusesAnEmptyBundle(t *testing.T) {
	dir := t.TempDir()
	_, _, err := publishBundle(nil, testPriv(t), dir, false, time.Unix(0, 0))
	if err == nil {
		t.Fatal("**0 本のバンドルを公開しました。** 端末は受け取らず、外したはずのルールが動き続けます")
	}
	if !strings.Contains(err.Error(), "--allow-empty") {
		t.Errorf("断り方に逃げ道が書かれていません: %v", err)
	}

	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatalf("読めません: %v", rerr)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("**断ったのにファイルを書きました**: %v", names)
	}
}

// 明示したときだけ通ること。
func TestAllowEmptyPublishesAnEmptyBundle(t *testing.T) {
	dir := t.TempDir()
	jsonPath, sigPath, err := publishBundle(nil, testPriv(t), dir, true, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("--allow-empty でも断られました: %v", err)
	}
	for _, p := range []string{jsonPath, sigPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s が書かれていません: %v", p, err)
		}
	}
}

// 1 本でもあれば、これまでどおり通ること。
func TestANonEmptyBundleIsUnaffected(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := publishBundle(someRules(), testPriv(t), dir, false, time.Unix(0, 0)); err != nil {
		t.Fatalf("1 本のバンドルが断られました: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "rules.json")); err != nil {
		t.Fatalf("書かれていません: %v", err)
	}
}

// 判定そのもの。
func TestGuardRuleCount(t *testing.T) {
	for _, c := range []struct {
		n          int
		allowEmpty bool
		wantErr    bool
	}{
		{0, false, true},
		{0, true, false},
		{1, false, false},
		{1, true, false},
	} {
		err := guardRuleCount(c.n, c.allowEmpty)
		if (err != nil) != c.wantErr {
			t.Errorf("n=%d allowEmpty=%v: err=%v（期待 wantErr=%v）",
				c.n, c.allowEmpty, err, c.wantErr)
		}
	}
}

// **書き出しの口はこれ 1 つだけ**であること。
//
// 断る判断と書き出しを別の関数に分けると、書き出しだけを呼ぶ経路が後から
// 生えて、空のバンドルが素通りします。`rules.json` を書く箇所が
// publishBundle の外に増えていないことを見ます。
func TestOnlyPublishBundleWritesTheBundle(t *testing.T) {
	src, err := srcscan.ReadCode("rules_publish.go")
	if err != nil {
		t.Fatalf("読めません: %v", err)
	}
	idx := strings.Index(src, "func publishBundle(")
	if idx < 0 {
		t.Fatal("publishBundle がありません")
	}
	end := strings.Index(src[idx:], "\n}\n")
	if end < 0 {
		t.Fatal("publishBundle の終わりを見つけられません")
	}
	body := srcscan.Code([]byte(src[idx : idx+end]))
	outside := strings.Count(src, "os.WriteFile(") - strings.Count(body, "os.WriteFile(")
	if strings.Count(src, "os.WriteFile(") == 0 {
		t.Fatal("`os.WriteFile(` を 1 件も見ていません。**走査が届いていない緑**です")
	}
	if outside != 0 {
		t.Errorf("**publishBundle の外で %d 箇所が書き出しています。** "+
			"0 本を断る判断を通らない経路です", outside)
	}
	if !strings.Contains(body, "guardRuleCount(") {
		t.Error("**publishBundle が guardRuleCount を呼んでいません。** 空のバンドルが素通りします")
	}
}

// **`--allow-empty` の既定は false であること。**
//
// 既定を true にすると、上の検査は全部緑のまま判定だけが効かなくなります
// （publishBundle には allowEmpty=true が渡るので、断る道に入らない）。
// 変異で実際に素通りしました。
func TestAllowEmptyDefaultsToFalse(t *testing.T) {
	cmd := newRulesPublishCmd()
	f := cmd.Flags().Lookup("allow-empty")
	if f == nil {
		t.Fatal("`--allow-empty` がありません。0 本を意図して公開する道が無くなります")
	}
	if f.DefValue != "false" {
		t.Fatalf("**`--allow-empty` の既定が %q です。** 既定で空のバンドルを"+
			"公開でき、取得の失敗が公開まで素通りします", f.DefValue)
	}
}

// 情報用のルール（PECheck・PEiD）は、有効でも一式に入れない。
// 本物の YARA でも正規のバイナリの大半に一致し、手動スキャンの結果を埋める。
func TestPublishDropsInformationalRules(t *testing.T) {
	dir := t.TempDir()
	rules := []rulebundle.Rule{
		{Name: "IsPE64", Content: "rule IsPE64 : PECheck\n{\n condition: true\n}", Severity: "low"},
		{Name: "Keep", Content: "rule Keep : RAT { condition: true }", Severity: "high"},
		{Name: "Vc80", Content: "rule Vc80 { condition: true }", Severity: "low", Tags: []string{"PEiD"}},
	}
	jsonPath, _, err := publishBundle(rules, testPriv(t), dir, false, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("断られました: %v", err)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var b rulebundle.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatalf("書いた一式を読めません: %v", err)
	}
	if len(b.YARA) != 1 || b.YARA[0].Name != "Keep" {
		var names []string
		for _, r := range b.YARA {
			names = append(names, r.Name)
		}
		t.Fatalf("一式のルール = %v（Keep だけのはず）", names)
	}
}

// 有効なルールが情報用だけなら、0 本として断る（空の一式を黙って配らない）。
func TestPublishRefusesWhenOnlyInformationalRulesRemain(t *testing.T) {
	dir := t.TempDir()
	rules := []rulebundle.Rule{{Name: "IsPE64", Content: "rule IsPE64 : PECheck { condition: true }"}}
	if _, _, err := publishBundle(rules, testPriv(t), dir, false, time.Unix(0, 0)); err == nil {
		t.Fatal("情報用だけの一式（実質 0 本）を公開しました")
	}
}

// --noop は何にも一致しない 1 本の一式を書き出す（台帳 P4-21。端末の YARA ルールを
// 全部外す手順）。**0 本の判定にも、配らないルールの間引きにも掛からないこと。**
// どちらかに掛かると、手順どおりに打っても書き出せない。
func TestNoopPublishesASingleRuleBundle(t *testing.T) {
	dir := t.TempDir()
	jsonPath, _, err := publishBundle(noopRules(), testPriv(t), dir, false, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("--noop の一式を書き出せません: %v", err)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var b rulebundle.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if len(b.YARA) != 1 || b.YARA[0].Name != noopRuleName {
		t.Fatalf("1 本の noop になっていません: %+v", b.YARA)
	}
	// 端末の試験（agent/internal/rulebundle/noop_bundle_test.go）が確かめた本文と同じであること。
	if b.YARA[0].Content != "rule kizashi_noop { condition: false }" {
		t.Fatalf("本文が端末で確かめた形と違います: %q", b.YARA[0].Content)
	}
}

func TestNoopDefaultsToFalse(t *testing.T) {
	f := newRulesPublishCmd().Flags().Lookup("noop")
	if f == nil {
		t.Fatal("`--noop` がありません。端末の YARA ルールを全部外す手順が成り立ちません")
	}
	if f.DefValue != "false" {
		t.Fatalf("**`--noop` の既定が %q です。** 普通の公開で全ルールが外れます", f.DefValue)
	}
}
