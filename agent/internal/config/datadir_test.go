package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// データディレクトリの決め方を、誰も自前で書き直していないこと。
//
// **この規則が 2 箇所にあったせいで食い違いました。** 片方だけ直しても、
// もう片方は正しく見えたまま残ります —— 実際、`filepath.Dir(agentBin)` と
// `filepath.Dir(configPath)` はどちらも単体では自然な式です。
//
// この検査は agent と watchdog の main.go を読み、データディレクトリを
// 自前で組み立てていないことを確かめます。
func TestNobodyReinventsTheDataDirRule(t *testing.T) {
	targets := map[string]string{
		"agent":    filepath.Join("..", "..", "cmd", "agent", "main.go"),
		"watchdog": filepath.Join("..", "..", "cmd", "watchdog", "main.go"),
	}
	// `dataDir := filepath.Dir(...)` の形を禁じます。共有規則を呼ぶべき場所です。
	bad := regexp.MustCompile(`dataDir\s*:?=\s*filepath\.Dir\(`)

	checked := 0
	for name, p := range targets {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s の main.go を読めません: %v", name, err)
			continue
		}
		checked++
		src := string(b)
		if bad.MatchString(src) {
			t.Errorf("%s がデータディレクトリを自前で組み立てています。"+
				"config.DataDir を使ってください。\n"+
				"  **書き手と読み手が別々に決めると、静かにずれます**"+
				"（updater の書き先と watchdog の読み先が実際にずれていました）", name)
		}
		if !strings.Contains(src, "config.DataDir(") {
			t.Errorf("%s が config.DataDir を呼んでいません。"+
				"共有規則を通らない経路が残っています", name)
		}
	}
	// **1 つも見ていないなら緑ではありません。**
	if checked != len(targets) {
		t.Fatalf("%d/%d しか走査できませんでした", checked, len(targets))
	}
}

// 規則そのもの: 設定ファイルの置かれたディレクトリを返すこと。
func TestDataDirIsTheConfigsDirectory(t *testing.T) {
	got := DataDir(filepath.Join("C:", "ProgramData", "EDRAgent", "agent.toml"))
	want := filepath.Join("C:", "ProgramData", "EDRAgent")
	if got != want {
		t.Errorf("DataDir=%q, want %q", got, want)
	}
}
