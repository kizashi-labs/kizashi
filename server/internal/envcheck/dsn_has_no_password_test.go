package envcheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// **配備物の DSN にパスワードを埋めないこと。**
//
// 埋めると percent-encode の規則に配備側が従う必要がある。従っていなかった
// —— 2026-11-06 の走査で **20 行・8 ファイル**（compose・スケール構成・監視・
// Helm・Ansible・Terraform の全部）が素のパスワードを URL に埋めていた。
//
//	@      pgx v5.11 以降は最初の @ で切るので、ホスト名が壊れる
//	%XX    percent-decode され、**黙って別のパスワードになる**
//	/ ? #  authority がそこで終わり、ホストと DB が狂う
//
// 実際に起きたこと:
//
//   - 検証環境の `P@ssw0rd` で api が起動不能になった（pgx を上げた時点で）
//   - postgres-exporter は `pg_up 0` を返した。**「DB が落ちた」と区別が
//     つかない**ので、PostgresDown が鳴っても原因はここだと分からない
//     （v0.15.0 で実測: `invalid URL escape "%rd"`）
//
// 正しい渡し方は、パスワードを DSN から外して環境変数に置くこと。pgconn は
// PGPASSWORD を読み、DSN の設定で上書きする（pgx v5.12 の
// pgconn/config.go:436）。exporter は DATA_SOURCE_URI/_USER/_PASS に分ける。
//
// **この検査は走査範囲そのものがゲートである。** 新しい配備ファイルを足した
// ときに拾えるよう、拡張子ではなくリポジトリ全体を歩いて、DSN らしい文字列を
// 含む行だけを見る。
func TestDeploymentDSNsCarryNoPassword(t *testing.T) {
	root := repoRootForDSNScan(t)

	// `scheme://user:<何か>@host` の形。`user@host`（パスワード無し）は通す。
	// `${VAR}` や `{{ var }}` や `$(VAR)` を含む形を特に狙う。
	embedded := regexp.MustCompile(`postgres(ql)?://[A-Za-z0-9_.-]+:[^@\s"']+@`)

	var hits []string
	var scanned, literals int
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			// `.claude/` は他セッションの作業場所。走査すると自分のブランチに
			// 無いファイルで自分の検査が落ちる（他のゲートと同じ除外）。
			case ".git", ".claude", "node_modules", "vendor", "dist", "downloads":
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".yml", ".yaml", ".tf", ".j2", ".tpl", ".env", ".example":
		default:
			// `.env.example` のように拡張子が二段のもの。
			if !strings.Contains(strings.ToLower(d.Name()), ".env") {
				return nil
			}
		}
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		scanned++
		for i, line := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(line)
			// 注記の中の説明（まさにこの壊れ方を書いている行）は対象外。
			if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
				continue
			}
			if !embedded.MatchString(line) {
				continue
			}
			// ★**除くのはパスの名前ではなく、値の形で。** パスで除くと
			// そのファイルが走査から落ち、次に本物が入っても出なくなる
			// （`.gitleaks.toml` の `paths` で 1,605 ファイルが走査外に
			// なった件と同じ）。
			//
			// 素通しできるのは「値が固定で、URL で意味を持つ文字を 1 つも
			// 含まない」場合だけ。それは構造的に壊れない。`${VAR}` や
			// `{{ var }}` や `$(VAR)` が入っていれば、中身は分からないので
			// 必ず指摘する。
			m := embedded.FindString(line)
			pw := m[strings.Index(m, ":")+1:]
			pw = pw[strings.Index(pw, ":")+1 : len(pw)-1] // scheme と user を落とす
			interpolated := strings.Contains(pw, "${") || strings.Contains(pw, "{{") ||
				strings.Contains(pw, "$(")
			if !interpolated && !strings.ContainsAny(pw, "@%/?#:[] ") {
				literals++
				continue
			}
			hits = append(hits, rel+":"+itoa(i+1)+": "+t)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できない: %v", err)
	}
	if scanned == 0 {
		t.Fatal("1 ファイルも走査していない。走査範囲が壊れている（0 件は緑ではない）")
	}
	t.Logf("走査した配備ファイル: %d / 固定値なので素通しした DSN: %d", scanned, literals)
	if len(hits) > 0 {
		t.Errorf("DSN にパスワードを埋めている行が %d 件あります。\n"+
			"パスワードは DSN から外し、PGPASSWORD（exporter は DATA_SOURCE_PASS）"+
			"で渡してください。\n  %s",
			len(hits), strings.Join(hits, "\n  "))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// **パスワードを DSN から外したら、渡す口も足すこと。**
//
// 外しただけでは繋がらない。実際に落とした（#1785 のレビュー指摘 P1）:
// `k8s/secret.yaml` の DATABASE_URL からパスワードを外したが、
// `k8s/server-{api,ingest,detect}.yaml` は Secret から **DATABASE_URL だけ**を
// 鍵名で取り込んでいたので、PGPASSWORD はコンテナに届かず認証が落ちる。
//
// **外す側と渡す側が別のファイルにある形が危ない。** 同じファイルの中で対に
// なっていることを見る。`envFrom` で丸ごと取る形は鍵名を挙げないので対象外。
func TestAPasswordlessDSNComesWithAWayToPassThePassword(t *testing.T) {
	root := repoRootForDSNScan(t)
	// `DATABASE_URL` / `DATA_SOURCE_URI` を、パスワードを含まない DSN に
	// 設定している行。`key: DATABASE_URL`（Secret から取り込む側）も拾う。
	//
	// 名前は境界で切る。`INGEST_DATABASE_URL`（ingestion の最小権限ロール、migration 560）は
	// パスワードを PGPASSWORD ではなく api が置くファイルで受け取るので、この対の
	// 検査の対象ではない（TestIngestionGetsNoOwnerCredentials が別に見ている）。
	setsDSN := regexp.MustCompile(`(^|[^A-Z_])(DATABASE_URL|DATA_SOURCE_URI)[^\n]*postgres(ql)?://[A-Za-z0-9_.{}$-]+@`)
	importsKey := regexp.MustCompile(`key:\s*DATABASE_URL`)

	var missing []string
	var paired int
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", "vendor", "dist", "downloads":
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".yml", ".yaml", ".tf", ".j2", ".tpl", ".env", ".example":
		default:
			if !strings.Contains(strings.ToLower(d.Name()), ".env") {
				return nil
			}
		}
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		body := string(b)
		var hit bool
		for _, line := range strings.Split(body, "\n") {
			tr := strings.TrimSpace(line)
			if strings.HasPrefix(tr, "#") || strings.HasPrefix(tr, "//") {
				continue
			}
			if setsDSN.MatchString(line) || importsKey.MatchString(line) {
				hit = true
				break
			}
		}
		if !hit {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		// ★**`envFrom` を「渡している」と数えないこと。** 最初はそれを
		// 抜け道にしていたが、**指摘された壊れ方そのものが `envFrom` を
		// 持っていた** —— `k8s/server-api.yaml` の `envFrom` が指すのは
		// `edr-platform-config` で、パスワードは入っていない。丸ごと
		// 取り込む形は「どの鍵が入っているか」をこのファイルから読めない
		// ので、通してしまえば検査にならない。
		//
		// ★**注記の中の語を数えないこと。** ここも最初は `body` 全体を
		// `strings.Contains` で見ていたが、**この変更が足した注記自身が
		// `PGPASSWORD` と書いている**ので、取り込みを外しても緑のままだった。
		// 指摘は本物でも、「出ないこと」は証拠にならない。
		//
		// 変異で確かめた: PGPASSWORD の取り込みを 1 つ外すと赤になる。
		// `envFrom` を数えた版と、注記を数えた版は、どちらも緑のままだった。
		var passes bool
		for _, line := range strings.Split(body, "\n") {
			tr := strings.TrimSpace(line)
			if strings.HasPrefix(tr, "#") || strings.HasPrefix(tr, "//") {
				continue
			}
			if strings.Contains(line, "PGPASSWORD") || strings.Contains(line, "DATA_SOURCE_PASS") {
				passes = true
				break
			}
		}
		if passes {
			paired++
			return nil
		}
		missing = append(missing, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("走査できない: %v", err)
	}
	if paired == 0 {
		t.Fatal("対になっている例が 1 件も無い。走査範囲が壊れている（0 件は緑ではない）")
	}
	t.Logf("対になっている配備ファイル: %d", paired)
	if len(missing) > 0 {
		t.Errorf("パスワードを含まない DSN を使っているのに、渡す口が無いファイルが %d 件:\n  %s\n"+
			"PGPASSWORD（exporter は DATA_SOURCE_PASS）を同じファイルで渡してください。",
			len(missing), strings.Join(missing, "\n  "))
	}
}

// repoRootForDSNScan はこのパッケージから見たリポジトリ根を返す。
func repoRootForDSNScan(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..", "..")
	if _, err := os.Stat(filepath.Join(root, "docker-compose.yml")); err != nil {
		t.Fatalf("リポジトリ根が見つからない: %v", err)
	}
	return root
}
