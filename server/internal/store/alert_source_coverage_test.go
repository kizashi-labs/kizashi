package store

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestEveryAlertInsertRecordsItsSource は、`alerts` へ書き込む **すべての** SQL が
// 出自（source 列）を書いていることを要求する。
//
// 経緯: 2026-09-03 に「アラートの 99.9% が source='custom'（列の既定値）で、
// どの検知経路が鳴らしたのか DB から数えられない」という欠陥を直した。そのときの
// 回帰ゲートは `internal/detection` パッケージだけを走査していた。
//
// **それでは足りなかった。** `alerts` への INSERT は 12 ファイルに散らばっていて、
// detection の外（scheduler / api/handlers / remediation / cmd/seed）にもある。
// 直した直後に検証環境を測ると、脆弱性スキャナ（internal/scheduler）の行だけが
// 'custom' のまま残っていた——**ゲートは緑のまま、穴だけが残っていた**。
// 検査の走査範囲が実装の広がりに追随していないと、こういう「直したつもり」を作る。
//
// なぜ出自が要るのか: 出自が無いと、経路ごとの死活はアラート題名の接頭辞
// （`[Sigma]` / `[BEHAVIORAL]` / `脆弱性検出:`）から推測するしかない。接頭辞は
// 表示のための文字列で、変えても何も落ちないので、判定の根拠にしてはいけない。
//
// 走査は `server/` 配下に限定している。リポジトリのルートから歩くと
// `.claude/worktrees/*` に入っている他セッションのチェックアウトまで拾って、
// この機だけ恒久的に赤くなる（同じ罠を `TestDockerfileGoVersionMatchesGoMod` が
// 踏んでいる）。
func TestEveryAlertInsertRecordsItsSource(t *testing.T) {
	serverDir := serverDirFromStorePkg(t)

	var checked int
	err := filepath.WalkDir(serverDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// 生成物と依存は見ない。
			switch d.Name() {
			case "vendor", "node_modules", ".git", "bin":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		src := string(b)

		for _, loc := range alertInsertRe.FindAllStringIndex(src, -1) {
			cols, ok := columnList(src[loc[1]:])
			if !ok {
				// 列指定の無い `INSERT INTO alerts SELECT …` などは対象外。
				continue
			}
			checked++
			if hasSourceColumn(cols) {
				continue
			}
			rel, _ := filepath.Rel(serverDir, path)
			t.Errorf("%s:%d — alerts への INSERT が source を書いていません（列: %s）。\n"+
				"出自を書かないと列の既定値 'custom' で保存され、**どの経路が鳴らしたのか "+
				"DB から数えられなくなります**。産出元の名前を snake_case で入れてください"+
				"（既存の語彙: sigma / behavioral / correlation / ioc / heartbeat / "+
				"vulnerability_scanner / retro_ioc / wazuh / seed など）",
				filepath.ToSlash(rel), lineOf(src, loc[0]), strings.Join(cols, ", "))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗: %v", err)
	}

	// 見つからないことを「合格」として扱うと、検査が黙って無意味になる。
	if checked == 0 {
		t.Fatal("alerts への INSERT が1つも見つかりませんでした。" +
			"書き込み方が変わったなら、この検査も一緒に見直すこと")
	}
	t.Logf("alerts への INSERT %d 箇所を検査しました", checked)
}

// alertInsertRe は `INSERT INTO alerts (` の直前まで。テーブル名の前方一致で
// `alerts_archive` のような別表を拾わないよう、直後が空白か開き括弧であることを要求する。
var alertInsertRe = regexp.MustCompile(`(?i)INSERT\s+INTO\s+alerts\s*(?:\()`)

// columnList は INSERT の列指定を返す。閉じ括弧までを列名として切り出す
// （現状どの経路も列指定の中に括弧を持たない）。
func columnList(after string) ([]string, bool) {
	end := strings.Index(after, ")")
	if end < 0 {
		return nil, false
	}
	raw := after[:end]
	var cols []string
	for _, c := range strings.Split(raw, ",") {
		c = strings.TrimSpace(c)
		// SQL は Go の生文字列に埋まっているので、改行とタブが混じる。
		c = strings.TrimSpace(strings.ReplaceAll(c, "\n", " "))
		if c != "" {
			cols = append(cols, c)
		}
	}
	return cols, len(cols) > 0
}

func hasSourceColumn(cols []string) bool {
	for _, c := range cols {
		if strings.EqualFold(c, "source") {
			return true
		}
	}
	return false
}

func lineOf(src string, off int) int {
	return strings.Count(src[:off], "\n") + 1
}

// serverDirFromStorePkg は internal/store から見た server/ ディレクトリを返す。
func serverDirFromStorePkg(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("作業ディレクトリの取得に失敗: %v", err)
	}
	// .../server/internal/store → .../server
	dir := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
		t.Fatalf("server ディレクトリを特定できません（%s に go.mod がありません）: %v", dir, err)
	}
	return dir
}
