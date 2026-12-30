package detection

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// パスの丸ごと一致を狙う指定に `contains` を使わないこと。
//
// **`contains` は「そのパスで始まる別のもの」まで拾います。**
//
//	TargetFilename|contains: '\Windows\System32\config\SYSTEM'
//
// これは `C:\Windows\System32\config\systemprofile\...` に一致します。
// あれは SYSTEM アカウントのユーザープロファイルで、**PowerShell が起動する
// たびに書き込まれます。**
//
// 実害が出ました。SAM Database Access は level: critical → severity 9 で、
// これは自動隔離の閾値 (AUTO_ISOLATE_MIN_SEVERITY 既定 9) にちょうど届きます。
// 検証EC2 では EVVIB8T に 5,328 件 / ENDPOINT-01 に 2,048 件が積み上がり、毎日
// 50〜60 件のペースで出続けていました。そして 2026-08-26 10:20、このアラートを
// 起点に自動修復エンジンが ENDPOINT-01 へ isolate を送り、**その 43 分後に
// その端末からのイベントが完全に途絶えました。**
//
// **隔離されると unisolate も届きません。** 誤検知で通信を切ると、切った側から
// 戻す手段が無くなります。だからここは「厳しすぎるくらいでちょうどいい」の
// 反対で、**広すぎる指定そのものが事故になります。**
//
// 検査するのは「ファイル名の末尾を狙っているのに contains を使っている」形
// だけです。プロセスのコマンドライン (CommandLine|contains) のように、途中に
// 現れることを狙う指定は正しいので触りません。
func TestFilePathRulesDoNotUseContainsForWholePaths(t *testing.T) {
	dir := filepath.Join("..", "..", "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("migrations を読めません: %v", err)
	}

	// **`TargetFilename` だけを見ます。**
	//
	// `Image|contains` や `ImageLoaded|contains` は「そのディレクトリ配下の
	// プロセス」を狙う指定で、contains が正しい書き方です。実際
	// 019_sigma_community_rules.sql は `\Microsoft Office\` と
	// `\Program Files\Microsoft` を並べて「Office 系から読まれた DLL」を
	// 捉えており、endswith にすると意味が壊れます。
	//
	// 危ないのは **ファイルそのものを名指ししているのに contains** の形です。
	// SAM/SYSTEM/SECURITY はレジストリハイブという「1 個のファイル」なので、
	// 前方一致で拾うと同じ名前で始まるディレクトリ (config\systemprofile) が
	// 巻き込まれます。
	blockRe := regexp.MustCompile(`(?m)^\s*(TargetFilename)\|contains:\s*$`)

	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		// 注記の行は srcscan で落とす（SQL なので `--` の行だけ。YAML の `- ` は残る）。
		lines := strings.Split(srcscan.CodeOf(e.Name(), b), "\n")
		for i, line := range lines {
			if !blockRe.MatchString(line) {
				continue
			}
			checked++
			field := strings.TrimSpace(strings.Split(line, "|")[0])
			// 直後の値行を見る。`- '...'` が続く限り。
			for j := i + 1; j < len(lines); j++ {
				v := strings.TrimSpace(lines[j])
				if !strings.HasPrefix(v, "- ") {
					break
				}
				val := strings.Trim(strings.TrimPrefix(v, "- "), `'"`)
				// **末尾がファイル名で、拡張子も区切りも無い形が危険。**
				// `\config\SYSTEM` のように「ディレクトリ名の先頭にもなり得る」
				// 語で終わるものを拾う。
				if !strings.Contains(val, `\`) {
					continue
				}
				last := val[strings.LastIndex(val, `\`)+1:]
				if last == "" || strings.Contains(last, ".") || strings.Contains(last, "*") {
					continue // 拡張子つきやワイルドカードは、まだ判断がつくので見逃す
				}
				t.Errorf("%s:%d %s|contains で %q を指定しています。\n"+
					"  **`contains` は「そのパスで始まる別のもの」まで拾います。**\n"+
					"  例: `\\config\\SYSTEM` は `\\config\\systemprofile\\...` に一致し、\n"+
					"  PowerShell の起動ごとに発火します（実測 7,376 件、うち 2 件が自動隔離を発火）。\n"+
					"  末尾を狙うなら `|endswith` にしてください",
					e.Name(), j+1, field, val)
			}
		}
	}

	// **1 つも見ていないなら、それは緑ではありません。**
	// 書式が変わって当たらなくなったときに、違反ゼロと同じ形にしないため。
	if checked == 0 {
		t.Fatal("TargetFilename|contains / Image|contains のブロックを 1 つも見つけられませんでした。走査が届いていません")
	}
	t.Logf("パス指定のブロックを %d 件検査しました", checked)
}
