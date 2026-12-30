package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 設定ファイルに書ける項目は、どこかが読んでいること。
//
// **誰も読まない設定項目は、運用者から見ると「設定済みで効いている機能」です。**
// 値はパースされ、既定値も持ち、生成されるテンプレートにも現れ、設定テストも
// 通ります。**書く側と読む側が食い違い、例外は上がらず、設定ファイルは正しく
// 見えます。**
//
// 2026-08-31 に実際に踏みました。`max_size_mb` / `max_backups` は
//
//	テンプレート (cmd/agent/main.go)  max_size_mb = 100
//	既定値       (config.go)          MaxSizeMB: 50
//	パース       (toml タグ)          ある
//	読む側                            **無い**
//
// で、ロガーは O_APPEND の素のファイルハンドルでした。ローテーションは
// 一度も存在せず、検証端末 WIN-ENDPOINT-01 の agent.log は 28.1 MB まで
// 伸びていました。端末は数か月動き続けるので、上限はありません。
//
// **この検査はソースを走査します。** 「読む側がいる」ことをコンパイラは
// 教えてくれません —— 構造体のフィールドは、誰も参照しなくても正当です。
func TestEveryTOMLFieldIsReadSomewhere(t *testing.T) {
	// **まだ塞げていない既知の穴。** 空にするのが目標で、増やすものではありません。
	// ここに足す前に、まず読む側を書いてください。
	knownUnread := map[string]string{
		"ConfigPollIntervalSec": "設定のホットリロード間隔。Manager は fsnotify 相当の別経路で動いており、この値は効いていません",
		"YARAScanOnExec":        "実行時 YARA スキャンの有効化。memscan は独自の間隔で回っており、この値は効いていません",

		// ★★ここには `ExcludedProcesses` と `AutoResponseEnabled` が載っていた。
		// 順 34 でポリシーの持ち回しを外したときに現れたもので（**このゲートが
		// 「読んで書き戻すだけ」を読み手として数えていた** —— 写しは消費ではない）、
		// **2026-11-30 に項目ごと撤去した**。読む側を書いたのではなく、消した。
		//
		// 消す側を選んだ理由は、名前が嘘をついていたからである:
		//   `auto_response_enabled` 「自動応答を止めるスイッチ」に見えて止まらない。
		//                           ★ 本物は**サーバ側**にある（順 35 で繋いだ
		//                           `settings` の同名の鍵と画面のスイッチ）。
		//                           端末側は名前が同じだけの別物で、読み手が無い
		//   `excluded_processes`     除外は実装されていない（端末でも、サーバの
		//                           プロファイル経路でも。後者は順 36 で購読者が
		//                           0 件と分かった）
		//
		// ★ 端末に既に置かれた `config.toml` はこの鍵を持ったままだが、
		// `Load` は `toml.Decode` で未知の鍵を**黙って無視する**（`Undecoded()`
		// を見ている所は無い）。だから既存の端末は壊れない。
	}

	src, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatalf("config.go を読めません: %v", err)
	}
	fieldRe := regexp.MustCompile("(?m)^\t(\\w+)\\s+[\\w\\[\\]\\.\\*]+\\s+`toml:")
	var fields []string
	for _, m := range fieldRe.FindAllStringSubmatch(string(src), -1) {
		fields = append(fields, m[1])
	}
	// **1 つも拾えないなら緑ではありません。** 構造体の書き方が変わって走査が
	// 空振りしたときに、黙って通り続けるのがいちばん困ります。
	if len(fields) < 20 {
		t.Fatalf("toml フィールドを %d 個しか拾えませんでした。走査が届いていません", len(fields))
	}

	body := readAgentSources(t)

	for _, f := range fields {
		if regexp.MustCompile(`\.` + f + `\b`).MatchString(body) {
			if why, ok := knownUnread[f]; ok {
				t.Errorf("%s は読まれるようになりましたが、まだ既知リストに載っています。"+
					"knownUnread から外してください（登録理由: %s）", f, why)
			}
			continue
		}
		if why, ok := knownUnread[f]; ok {
			t.Logf("既知の未読項目: %s —— %s", f, why)
			continue
		}
		t.Errorf("設定項目 %s を読むコードがありません。\n"+
			"  **設定できるのに効かない項目は、運用者には「設定済み」に見えます**\n"+
			"  （max_size_mb で実際に起きました。ログが無限に伸びていました。2026-08-31 実測）。\n"+
			"  読む側を書くか、フィールドごと消してください", f)
	}
}

// readAgentSources concatenates every non-test .go file in the agent module
// except config.go itself (its own declarations must not count as consumers).
func readAgentSources(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..")
	var b strings.Builder
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // 読めない枝は飛ばします。走査の空振りは上の下限で検出します
		}
		if info.IsDir() {
			if name := info.Name(); name == ".git" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		name := info.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		if filepath.Base(filepath.Dir(p)) == "config" && name == "config.go" {
			return nil
		}
		c, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		b.Write(c)
		b.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗しました: %v", err)
	}
	if b.Len() < 100_000 {
		t.Fatalf("走査したソースが %d バイトしかありません。届いていません", b.Len())
	}
	return b.String()
}
