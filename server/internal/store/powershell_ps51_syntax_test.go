package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// `#Requires -Version 5.1` と宣言した .ps1 に、PowerShell 7 以降でしか
// 使えない構文が混ざっていないこと。
//
// **混ざると、そのスクリプトは 1 行も走りません。** PowerShell はファイル
// 全体をパースしてから実行するので、どこか 1 か所に `??` があるだけで
// 起動時に落ちます。構文エラーとして出ますが、実際に壊れているのは
// たった 1 行なので、原因が分かりにくい形をしています。
//
// 実測 (2026-09-07): deploy/install/install.ps1 と
// agent/deploy/windows/Install-EDRAgent.ps1 の 2 本が、いずれも
// `#Requires -Version 5.1` を宣言しながら `??` を使っていました。
// Windows 標準の PowerShell 5.1 でパースさせると:
//
//	行 44: Unexpected token '??' in expression or statement.
//
// **Windows でのエージェント導入手順が、成立していませんでした。**
//
// CI では捕まりません。ubuntu ランナーの pwsh は PowerShell 7 で `??` を
// 受け付けます。**動くところで走らせても、動かないことは分かりません。**
// なので構文解析ではなく静的な走査で見ます。
//
// BOM の検査 (powershell_bom_test.go) と同じ理由でこの package に置いて
// あります。store とは関係がありません。
func TestPowerShell51ScriptsAvoidPS7OnlySyntax(t *testing.T) {
	root := filepath.Join("..", "..", "..")

	// PowerShell 7.0 で入った null 合体演算子。5.1 はパースできません。
	//
	// `??` と `??=` だけを見ます。三項演算子 (`? :`) と null 条件アクセス
	// (`?.`) は、正規表現・比較・変数名の中の `?` と見分けが付かず、
	// 誤検出のほうが多くなります。**取りこぼしても嘘は言わない側に倒します。**
	nullCoalesce := regexp.MustCompile(`\?\?`)

	type offence struct {
		file string
		line int
		text string
	}
	var offences []offence

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil //nolint:nilerr
		}
		if info.IsDir() {
			// `.claude` は他セッションの作業場所。走査すると自分のブランチに
			// 無いファイルで自分の検査が落ちます（powershell_bom_test.go と同じ）。
			switch info.Name() {
			case ".git", ".claude", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(filepath.Ext(path), ".ps1") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil //nolint:nilerr
		}
		body := strings.TrimPrefix(string(raw), "\ufeff")
		// 宣言は注記を落とした中身で見る（PowerShell なので #Requires は残る）。
		if !strings.Contains(srcscan.CodeOf(path, raw), "#Requires -Version 5.1") {
			return nil // 5.1 を要求していないなら、この検査の対象外
		}
		rel, _ := filepath.Rel(root, path)
		for i, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue // コメントは走らない
			}
			if nullCoalesce.MatchString(line) {
				offences = append(offences, offence{filepath.ToSlash(rel), i + 1, trimmed})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	for _, o := range offences {
		t.Errorf("%s:%d は `#Requires -Version 5.1` を宣言していますが、"+
			"PowerShell 7 以降でしか使えない `??` を使っています。**Windows 標準の "+
			"5.1 はファイル全体のパースに失敗し、スクリプトは 1 行も走りません。** "+
			"`$(if ($x) { $x } else { 'default' })` で書いてください: %s",
			o.file, o.line, o.text)
	}
}
