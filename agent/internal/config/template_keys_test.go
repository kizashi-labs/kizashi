package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 雛形が config.toml に書く鍵は、端末が読める鍵であること。
//
// **これは `TestEveryTOMLFieldIsReadSomewhere` の裏返しである。** あちらは
// 「構造体にある項目に読み手がいるか」を見る。こちらは「**雛形が書く鍵が
// 構造体にあるか**」を見る。両方要るのは、嘘のつき方が 2 通りあるから:
//
//	構造体にあって読み手が無い   設定できるのに効かない（max_size_mb、2026-08-31）
//	雛形が書いて構造体に無い     ★**項目を消したあと、雛形だけが残る**
//
// 後者は 2026-11-30 に実際に起きうる形になった。`auto_response_enabled` と
// `excluded_processes` を構造体から消したが、**`Load` は `toml.Decode` で
// 未知の鍵を黙って無視する**（`Undecoded()` を見ている所は無い）。だから
// 雛形に書き戻しても、どの検査も落ちず、エラーも出ず、設定ファイルには
// その行が載る。**運用者から見れば「設定済みで効いている機能」のままである。**
//
// 消した鍵が戻ってくる経路は 1 つではない。インストーラは 6 本あり、
// README にも 2 か所に雛形が載っている。1 本だけ直し忘れても誰も気づかない。
func TestEveryKeyTheTemplatesWriteIsAKeyTheAgentReads(t *testing.T) {
	t.Skip("公開版の agent は Windows 専用で、Linux・macOS のファイルを同梱しない")
	// 端末向けの config.toml を書く所、全部。**README も入れる** ——
	// 読んだ人がそのまま写すので、雛形と同じ重みを持つ。
	writers := []string{
		"../../cmd/agent/enrollcmd.go",
		"../../cmd/agent/writeconfig.go",
		"../../deploy/linux/install.sh",
		"../../deploy/windows/Install-EDRAgent.ps1",
		"../../../deploy/install/install.sh",
		"../../../deploy/install/install.ps1",
		"../../../deploy/install/README.md",
	}

	// 端末の設定と無関係な TOML を雛形が書くようになったら、ここに足す。
	// **空にしてある。** 足すのは意図した行為であってほしい。
	skipSections := map[string]bool{}

	known := tomlKeysBySection(t)
	if len(known) < 5 {
		t.Fatalf("config.go から節を %d 個しか拾えませんでした。走査が届いていません", len(known))
	}

	sectionRe := regexp.MustCompile(`^\[([a-z0-9_]+)\]\s*$`)
	keyRe := regexp.MustCompile(`^([a-z][a-z0-9_]*)\s*=`)

	checked := 0
	for _, w := range writers {
		data, err := os.ReadFile(w)
		if err != nil {
			t.Fatalf("%s を読めません: %v（雛形を増やしたら、この一覧にも足してください）", w, err)
		}
		section := ""
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimRight(line, "\r")
			trimmed := strings.TrimSpace(line)
			// ★**空行で節を閉じる。** 雛形の中では節の鍵は連続しており、
			// 節と節のあいだは空行で区切られている。閉じないと、雛形が
			// 終わったあとのシェルや PowerShell の行（`binpath= …`）を
			// 最後の節の鍵として数えてしまう（実測: `[quarantine]` に
			// `binpath` / `start` / `obj` を書いていると報告した）。
			if trimmed == "" {
				section = ""
				continue
			}
			// **コメント行は数えない。** 注記で検査を満たせないようにするのと
			// 同じ理由で、注記に残した鍵で検査を落とすのも困る。
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			if m := sectionRe.FindStringSubmatch(trimmed); m != nil {
				section = m[1]
				if _, ok := known[section]; !ok {
					// ★★**知らない節は飛ばさない。赤にする。**
					//
					// 最初は「端末の設定と無関係な TOML かもしれない」と
					// 飛ばしていた。**変異で測ったら、それが穴だった** ——
					// 撤去した鍵を節ごと（`[response]` ＋
					// `auto_response_enabled`）書き戻す変異が、この検査を
					// 素通りした。消えた鍵が戻ってくるのは、まさにこの形である。
					//
					// 7 本の雛形が書く節は全部 config.go にある（2026-11-30 実測）。
					// 無関係な TOML を足すなら、下の skipSections に**意図して**
					// 載せること。
					if !skipSections[section] {
						t.Errorf("%s が節 [%s] を書いていますが、config.go に該当する節がありません。\n"+
							"  **節ごと書き戻された鍵は、節が無いぶん余計に目立ちません**（撤去した\n"+
							"  `[response]` がこの形で戻りました）。読む側を書くか、雛形から落として\n"+
							"  ください。端末の設定と無関係な TOML なら skipSections に足してください", w, section)
					}
					section = ""
				}
				continue
			}
			if section == "" {
				continue
			}
			m := keyRe.FindStringSubmatch(trimmed)
			if m == nil {
				continue
			}
			checked++
			key := m[1]
			if !known[section][key] {
				t.Errorf("%s が [%s] に %q を書いていますが、config.go に該当する項目がありません。\n"+
					"  **`Load` は未知の鍵を黙って無視します**（`toml.Decode` で `Undecoded()` を見ていない）。\n"+
					"  落ちも警告も出ないので、運用者には「設定済みで効いている」ように見えます。\n"+
					"  読む側を書くか、雛形からこの行を落としてください", w, section, key)
			}
		}
	}

	// **1 つも数えていないなら緑ではありません。** 雛形の書き方が変わって
	// 走査が空振りしたときに、黙って通り続けるのがいちばん困ります。
	if checked < 30 {
		t.Fatalf("雛形の鍵を %d 個しか数えていません。走査が届いていません", checked)
	}

	// ★ 撤去した 2 鍵は名指しでも留める。節ごとの照合は「節が config.go に
	// あるか」から始まるので、**節の外や別の節に紛れ込んだ 1 行**は捕まえ
	// にくい。名指しは構造体と雛形の両方を見る。
	for _, gone := range []string{"auto_response_enabled", "excluded_processes"} {
		for _, keys := range known {
			if keys[gone] {
				t.Errorf("%q が config.go に戻っています。"+
					"**読み手を書いたうえで**、この名指しを外してください（台帳 P5-40）", gone)
			}
		}
		for _, w := range writers {
			data, err := os.ReadFile(w)
			if err != nil {
				continue // 存在は上の走査が測っている
			}
			for _, line := range strings.Split(string(data), "\n") {
				trimmed := strings.TrimSpace(strings.TrimRight(line, "\r"))
				if strings.HasPrefix(trimmed, "#") {
					continue
				}
				if regexp.MustCompile(`^` + gone + `\s*=`).MatchString(trimmed) {
					t.Errorf("%s が %q を書き戻しています。\n"+
						"  これは 2026-11-30 に撤去した鍵で、**読む側はありません**。\n"+
						"  `Load` は未知の鍵を黙って無視するので、書いても効きません（台帳 P5-40）", w, gone)
				}
			}
		}
	}
}

// tomlKeysBySection reads config.go and returns section tag -> set of key tags.
func tomlKeysBySection(t *testing.T) map[string]map[string]bool {
	t.Helper()
	src, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatalf("config.go を読めません: %v", err)
	}
	text := string(src)

	// Config の節: `Logging    LoggingConfig    `toml:"logging"``
	topRe := regexp.MustCompile("(?m)^\t\\w+\\s+(\\w+)\\s+`toml:\"([a-z0-9_]+)\"`")
	// 各型の中身
	fieldRe := regexp.MustCompile("(?m)^\t\\w+\\s+[\\w\\[\\]\\.\\*]+\\s+`toml:\"([a-z0-9_]+)\"`")

	out := map[string]map[string]bool{}
	cfgStart := strings.Index(text, "type Config struct {")
	if cfgStart < 0 {
		t.Fatal("type Config struct が見つかりません。走査が届いていません")
	}
	cfgEnd := strings.Index(text[cfgStart:], "\n}")
	if cfgEnd < 0 {
		t.Fatal("Config の閉じ括弧が見つかりません")
	}
	for _, m := range topRe.FindAllStringSubmatch(text[cfgStart:cfgStart+cfgEnd], -1) {
		typeName, section := m[1], m[2]
		s := strings.Index(text, "type "+typeName+" struct {")
		if s < 0 {
			t.Errorf("型 %s の宣言が見つかりません", typeName)
			continue
		}
		e := strings.Index(text[s:], "\n}")
		if e < 0 {
			t.Errorf("型 %s の閉じ括弧が見つかりません", typeName)
			continue
		}
		keys := map[string]bool{}
		for _, f := range fieldRe.FindAllStringSubmatch(text[s:s+e], -1) {
			keys[f[1]] = true
		}
		out[section] = keys
	}
	return out
}

// 雛形の置き場所が動いたら、この検査が最初に気づくこと（パスの実在を測る）。
func TestTheTemplateWriterPathsStillExist(t *testing.T) {
	for _, w := range []string{
		filepath.Join("..", "..", "cmd", "agent", "writeconfig.go"),
		filepath.Join("..", "..", "..", "deploy", "install", "install.sh"),
	} {
		if _, err := os.Stat(w); err != nil {
			t.Errorf("%s がありません: %v", w, err)
		}
	}
}
