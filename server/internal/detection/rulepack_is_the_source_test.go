package detection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// rules テーブルの正はルールパックであって migration ではないこと。
//
// **api は起動のたびにルールパックで rules を上書きします。**
//
//	03:09:55  migration 461 適用（UPDATE 1）
//	03:09:58  ルールパックを読み込みました rules=339 updated=339   ← 打ち消す
//
// 実際にこれを 2 回やりました。SAM Database Access の誤検知を直すつもりで
// migration 460 / 461 を書き、どちらも 3 秒後にルールパックで上書きされて
// いました。460 は LIKE のエスケープで 0 行、461 は正しく 1 行更新したのに、
// **起動時の上書きで無かったことになりました。**
//
// **どちらも「失敗」としては現れません。** migration は成功して
// schema_migrations に記録され、ログにも「マイグレーション適用完了」と出ます。
// 実際にルールが変わったかは、DB を読むまで分かりません。
//
// この検査は「migration が rules テーブルの content を書き換えようとしていないか」
// を見ます。見つけたら、それはルールパック側で直すべきものです。
func TestMigrationsDoNotEditRuleContent(t *testing.T) {
	dir := filepath.Join("..", "..", "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("migrations を読めません: %v", err)
	}

	// **既存の 41 件は見ません。** あれらは rules.content を書き換えていますが、
	// **同じ内容がルールパックにも入っています** —— 例えば
	// 286_fix_psexec_lateral_movement_fp.sql が入れた PsExec の YAML は、
	// rulepacks/core.json にも同一の形で存在します。両方を更新する運用が
	// できていました。
	//
	// 取り残されたのは SAM と /etc/passwd だけで、**その手順を知らずに
	// migration だけで直そうとしたのが 460 / 461 です。** 手順は CLAUDE.md に
	// 書きました。ここが留めるのは「これから足すもの」です。
	//
	// 既存を一件ずつ列挙する代わりに番号で区切ります。**どこから先が新しい
	// 約束なのかが、リストより読み取りやすいためです。**
	const firstMigrationUnderThisRule = 462

	// **「走査が届いていない」と「対象がまだ無い」を分けます。**
	// この規則より新しい migration は、はじめは 1 件もありません。それを
	// 「検査が空振り」と同じ扱いにすると、最初から落ち続けます。
	// 届いているかは .sql が読めたかどうかで見ます。
	scanned, checked := 0, 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		scanned++
		if n := migrationNumber(e.Name()); n < firstMigrationUnderThisRule {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		src := strings.ToLower(srcscan.Code(b))
		checked++
		// `UPDATE rules ... SET ... content` の形だけを見る。
		// enabled や severity の切り替えは運用上あり得るので触らない。
		if !strings.Contains(src, "update rules") {
			continue
		}
		if strings.Contains(src, "set content") || strings.Contains(src, "content =") ||
			strings.Contains(src, "content=") {
			t.Errorf("%s: migration が rules.content を書き換えています。\n"+
				"  **api は起動のたびにルールパックで rules を上書きするので、これは打ち消されます**\n"+
				"  （migration 460/461 で 2 回やりました）。rulepacks/*.json を直してください",
				e.Name())
		}
	}
	if scanned == 0 {
		t.Fatal("migrations に .sql が 1 つもありません。走査が届いていません")
	}
	t.Logf("migration %d 件のうち、%d 番以降の %d 件を検査しました",
		scanned, firstMigrationUnderThisRule, checked)
}

// migrationNumber は "462_foo.sql" の 462 を返す。取れなければ -1。
func migrationNumber(name string) int {
	i := strings.IndexByte(name, '_')
	if i <= 0 {
		return -1
	}
	n, err := strconv.Atoi(name[:i])
	if err != nil {
		return -1
	}
	return n
}

// 自動隔離の閾値に届くルールが、パスの前方一致で書かれていないこと。
//
// `TargetFilename|contains: '/etc/passwd'` は `/etc/passwd-`、`/etc/passwd+`、
// `/etc/passwd.lock`、`/etc/passwd.4053664` にも一致します。**passwd コマンドは
// これらを必ず作る**ので、1 回のユーザー追加が 5〜6 件のアラートになります
// （検証EC2 で 20,906 件）。
//
// Windows の SAM も同じでした。`\config\SYSTEM` が
// `\config\systemprofile\...` に一致し、**PowerShell の起動ごとに** severity 9
// のアラートが出て、自動隔離の閾値に達していました。実際に端末 1 台が隔離され、
// 復旧に EBS の付け替えが要りました。
//
// severity 9 以上に絞るのは、そこが `AUTO_ISOLATE_MIN_SEVERITY` の既定だから
// です。**低い重大度の contains は誤検知でもアラートで済みますが、9 以上は
// 端末が止まります。**
func TestHighSeverityRulesDoNotPrefixMatchFilePaths(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "rulepacks")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("rulepacks を読めません: %v", err)
	}

	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		var doc struct {
			Rules []struct {
				Name     string `json:"name"`
				Severity int    `json:"severity"`
				Content  string `json:"content"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			continue // ルールパック以外の JSON
		}
		for _, r := range doc.Rules {
			checked++
			if r.Severity < 9 {
				continue
			}
			if strings.Contains(r.Content, "TargetFilename|contains:") {
				t.Errorf("%s: [severity %d] %q が TargetFilename|contains を使っています。\n"+
					"  **前方一致は `/etc/passwd-` や `\\config\\systemprofile\\` まで拾います。**\n"+
					"  severity %d は自動隔離の閾値なので、誤検知が端末を止めます。endswith にしてください",
					e.Name(), r.Severity, r.Name, r.Severity)
			}
		}
	}
	if checked == 0 {
		t.Fatal("ルールを 1 つも見ていません。走査が届いていません")
	}
	t.Logf("ルールパックのルールを %d 件検査しました", checked)
}
