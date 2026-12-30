package notification

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// TestComposeDeliversSMTPEnvToTheServiceThatReadsIt は配線を守る検査で、
// コードは見ていない。
//
// 2026-09-05 に検証EC2 で見つかった欠陥: `docker-compose.yml` は SMTP_* を
// **1つもコンテナに渡していなかった**。`.env` に書いても api の environment に
// 入らないので、起動ごとにこう言い続けていた。
//
//	SMTP_HOST が未設定のためメール送信はスタブ出力にフォールバックします
//	SMTP_HOSTが設定されていないためメール通知は無効です
//	ダイジェストスケジューラー無効 (SMTP未設定またはDIGEST_RECIPIENTS未設定)
//
// **設定した側からは「.env に書いたのに効かない」としか見えない。** ログは
// 正しく「未設定」と報告しており、壊れていたのは配線だけで、直す相手は Go では
// なく compose だった（[[compose_egress_test]] と同じ形）。
//
// もう一つ、この検査を書いた過程で見つかった: **資格情報の綴りは2組あった。**
// `.env.example` は `SMTP_USER` / `SMTP_PASS` を勧めていたが、
// `internal/email`（招待・再設定・確認）と `email_notifier`（アラート通知）は
// `SMTP_USERNAME` / `SMTP_PASSWORD` を読み、`SMTP_USER` / `SMTP_PASS` を
// 読んでいたのは cmd/api の Email MFA (OTP) 送信**だけ**だった。
//
// つまり例に従うと **MFA のワンタイムコードは届くのに、招待・パスワード
// 再設定・アラート通知だけが資格情報なしで AUTH を飛ばす**（逆もある）。
// ホストは共通なのでスタブへは落ちず、**半分だけ動いていることが
// 外から見えない。** いまはどちらの綴りでも読める
// (server/internal/email/env.go)。
//
// ★この事実は**検査を書く前の grep では見落としていた**。`os.Getenv(` だけを
// 探して `getEnv(` を見ていなかったため「どこも読んでいない」と誤読した。
// 走査は呼び出しの綴りも取りこぼす。
//
// 判定の作り: 読む名前を一覧で固定せず、**`internal/email` と
// `email_notifier.go` が実際に `os.Getenv` している名前を走査して集める**。
// 固定するとキーが増えたときに更新漏れですり抜け、それはこの検査が防ごうと
// している欠陥と同じ形になる。
func TestComposeDeliversSMTPEnvToTheServiceThatReadsIt(t *testing.T) {
	root := repoRootFromNotificationPkg(t)

	// 1) 環境変数ベースのメール送信を組み立てる cmd/* を洗い出す。
	//    列挙で固定しない（新しく読む側が増えたときに気づけなくなる）。
	cmds, err := filepath.Glob(filepath.Join(root, "server", "cmd", "*", "main.go"))
	if err != nil || len(cmds) == 0 {
		t.Fatalf("server/cmd/*/main.go が見つかりません: %v", err)
	}
	var mailers []string
	for _, c := range cmds {
		b, err := os.ReadFile(c)
		if err != nil {
			t.Fatalf("読み込みに失敗: %s: %v", c, err)
		}
		src := string(b)
		if strings.Contains(src, "email.NewSenderFromEnv(") ||
			strings.Contains(src, "notification.NewEmailNotifier(") {
			mailers = append(mailers, filepath.Base(filepath.Dir(c)))
		}
	}
	if len(mailers) == 0 {
		t.Fatal("env ベースのメール送信を組み立てる cmd が1つも無い。" +
			"構築ごと消えたなら、この検査も一緒に見直すこと")
	}

	// 2) その送信側が実際に読む環境変数名を走査して集める。
	keys := scanMailEnvKeys(t, root)
	if len(keys) < 4 {
		// **「違反 0 件」と「何も読んでいない」は同じ形をしている。**
		t.Fatalf("走査できた SMTP 系の環境変数が %d 個しかない。走査が壊れている疑い: %v", len(keys), keys)
	}

	// 3) compose の該当サービスの environment に全部並んでいるか。
	composePath := filepath.Join(root, "docker-compose.yml")
	b, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("docker-compose.yml の読み込みに失敗: %v", err)
	}
	compose := srcscan.Code(b)
	for _, svc := range mailers {
		env := serviceEnvBlock(t, compose, svc)
		for _, k := range keys {
			if !strings.Contains(env, k+":") {
				t.Errorf("docker-compose.yml の %s サービスが %s を渡していない。"+
					"`.env` に書いてもコンテナには入らないので、"+
					"起動ログは「未設定」と言い続ける", svc, k)
			}
		}
	}

	// 4) `.env.example` が、読まれない綴りを勧めていないか。
	exPath := filepath.Join(root, ".env.example")
	eb, err := os.ReadFile(exPath)
	if err != nil {
		t.Fatalf(".env.example の読み込みに失敗: %v", err)
	}
	example := string(eb)
	for _, k := range keys {
		if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(k) + `=`).MatchString(example) {
			t.Errorf(".env.example が %s を載せていない。運用者は例を写すので、"+
				"載っていない鍵は設定されない", k)
		}
	}
}

// scanMailEnvKeys は env ベースのメール送信側が読む環境変数名を集める。
func scanMailEnvKeys(t *testing.T, root string) []string {
	t.Helper()
	// `os.Getenv("X")` と、cmd/api の `getEnv("X", ...)` の両方を拾う。
	re := regexp.MustCompile(`(?:os\.Getenv|getEnv)\("((?:SMTP|DIGEST|BRIEFING)_[A-Z0-9_]+)"`)
	seen := map[string]bool{}
	targets := []string{
		filepath.Join(root, "server", "internal", "email"),
		filepath.Join(root, "server", "internal", "notification"),
		filepath.Join(root, "server", "cmd", "api"),
	}
	for _, dir := range targets {
		err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				seen[m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("走査に失敗: %s: %v", dir, err)
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	return keys
}

// serviceEnvBlock は compose から1サービスの environment ブロックを切り出す。
func serviceEnvBlock(t *testing.T, compose, service string) string {
	t.Helper()
	// **改行は \n に正規化する。** CRLF のまま行頭判定すると Windows だけ
	// 別の答えを出す（この repo では実際に何度か起きている）。
	compose = strings.ReplaceAll(compose, "\r\n", "\n")
	start := strings.Index(compose, "\n  "+service+":")
	if start < 0 {
		t.Fatalf("docker-compose.yml に %s サービスが無い", service)
	}
	rest := compose[start+1:]
	// 次のサービス（インデント2の行）までが1サービス。
	next := regexp.MustCompile(`(?m)^  [a-z0-9_-]+:`).FindStringIndex(rest[1:])
	if next != nil {
		rest = rest[:next[0]+1]
	}
	return rest
}
