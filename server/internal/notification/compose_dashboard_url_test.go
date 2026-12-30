package notification

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// TestDashboardLinkPointsAtTheFrontend は通知の「詳細を見る」が
// **人が開ける URL** を指していることを守る検査。
//
// 2026-09-07 に利用者からの報告で見つかった欠陥: Slack の通知は届いていて、
// 内容も正しいのに、「詳細を見る」を押すと 404 の画面が出るだけだった。
//
// 原因は compose の 1 行:
//
//	detection:
//	  EDR_BASE_URL: ${SERVER_URL:-http://localhost:8080}   # ← API のアドレス
//
// `SERVER_URL` は API (:8080) を指す。Dispatcher はこれを起点に
// `<base>/alerts/<id>` を組むので、リンクは API の存在しない経路を指す。
// 実測 (検証環境):
//
//	http://203.0.113.10:8080/alerts/<id>       → 404
//	https://203-0-113-10.nip.io/alerts/<id>    → 200
//
// ★この欠陥の形が厄介なところ: **送信は成功し、通知履歴も成功で残る。**
// アラートも保存されている。壊れているのはリンクだけなので、サーバ側の
// どの指標を見ても異常が出ず、**押した人にしか分からない**。だから
// 「送れたか」を数える検査では捕まらず、配線そのものを見る必要がある。
//
// ★同じ形が **CSPM の定期スキャン通知にも残っていた**（#1052 の後追いで
// 見つけた）。`WithNotifier(dispatcher, baseURL)` で `<base>/cloud-security`
// を組んでいた。**最初の検査は `NewDispatcher` の呼び出し箇所しか見て
// おらず、これを素通りさせた** —— 「その 1 箇所」を数えたのが誤りで、
// 数えるべきは**リンクの起点を受け取る関数すべて**だった。
//
// 判定の作り: 起点を受け取る引数の名前を `dashboardURL` に統一し、
// **`dashboardURL string` を引数に持つ関数を走査で集めて**、その位置の
// 実引数を全呼び出し箇所で検査する。関数名を列挙しないので、3 つ目の
// 経路が増えたときも自動的に対象になる。
func TestDashboardLinkPointsAtTheFrontend(t *testing.T) {
	root := repoRootFromNotificationPkg(t)

	cmds, err := filepath.Glob(filepath.Join(root, "server", "cmd", "*", "main.go"))
	if err != nil || len(cmds) == 0 {
		t.Fatalf("server/cmd/*/main.go が見つかりません: %v", err)
	}

	// 1) Dispatcher を組み立てる cmd を走査で集める（compose 側の検査に使う）。
	var senders []string
	for _, c := range cmds {
		b, err := os.ReadFile(c)
		if err != nil {
			t.Fatalf("読み込みに失敗: %s: %v", c, err)
		}
		if strings.Contains(string(b), "notification.NewDispatcher(") {
			senders = append(senders, filepath.Base(filepath.Dir(c)))
		}
	}
	// **「違反 0 件」と「1 つも見ていない」は同じ形をしている。**
	if len(senders) < 2 {
		t.Fatalf("notification.NewDispatcher を組み立てる cmd が %d 個しか見つからない (期待: api と detection)。"+
			"構築が移動したならこの検査も一緒に見直すこと: %v", len(senders), senders)
	}

	// 2) リンクの起点を受け取る関数すべてについて、渡している実引数を検査する。
	checkDashboardURLArguments(t, root)

	// 3) compose が FRONTEND_URL を実際にコンテナへ渡していること。
	//    渡し忘れると Go 側は既定値に落ち、設定した側からは
	//    「.env に書いたのに効かない」としか見えない。
	composePath := filepath.Join(root, "docker-compose.yml")
	cb, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("docker-compose.yml の読み込みに失敗: %v", err)
	}
	compose := srcscan.Code(cb)
	wantPort := frontendPublishedPort(t, compose)

	for _, svc := range senders {
		env := serviceEnvBlock(t, compose, svc)
		line := envAssignment(env, "FRONTEND_URL")
		if line == "" {
			t.Errorf("docker-compose.yml の %s サービスが FRONTEND_URL を渡していない。"+
				"通知のリンク先が既定値のままになる", svc)
			continue
		}
		// 差し込み元の変数名がずれていないか (今回の欠陥そのもの)。
		if !strings.Contains(line, "${FRONTEND_URL") {
			t.Errorf("docker-compose.yml の %s サービスの FRONTEND_URL が別の変数から来ている: %s。"+
				"運用者が FRONTEND_URL を設定しても効かない", svc, strings.TrimSpace(line))
		}
		// 既定値が localhost なら、フロントエンドが公開しているポートと一致すること。
		// ポートは compose の frontend サービスから取る（数字を二重に持たない）。
		if def := defaultOfInterpolation(line); def != "" && strings.Contains(def, "localhost") {
			if !strings.HasSuffix(def, ":"+wantPort) {
				t.Errorf("docker-compose.yml の %s サービスの FRONTEND_URL 既定値 %q が"+
					"フロントエンドの公開ポート %s を指していない。"+
					"素の `docker compose up` では通知のリンクが 404 になる", svc, def, wantPort)
			}
		}
	}

	// 4) 受け手側 —— `<base>/alerts/<id>` を描く画面が実在すること。
	//    起点が正しくても経路が無ければ 404 は同じように出る。
	route := filepath.Join(root, "frontend", "app", "alerts", "[id]", "page.tsx")
	if _, err := os.Stat(route); err != nil {
		t.Errorf("frontend に /alerts/<id> の画面が無い (%s)。"+
			"Dispatcher が組む既定のリンク先が存在しないことになる: %v", route, err)
	}
}

// dashboardSink はリンクの起点を受け取る関数 1 つ。
type dashboardSink struct {
	index  int    // dashboardURL が何番目の引数か
	method bool   // レシーバ付きか (呼び出し側の修飾子で絞れない)
	pkg    string // 宣言している package 名
}

// dashboardCall は呼び出し 1 箇所。
type dashboardCall struct {
	qualifier string // `x.Name(` の x。修飾されていなければ空
	args      []string
}

// checkDashboardURLArguments は `dashboardURL string` を引数に持つ関数を
// 走査で集め、その位置に渡っている実引数がフロントエンド由来かを見る。
//
// 許すのは名前に `frontend` を含む式と、`dashboardURL` で終わる式
// (既に検査済みの値の受け渡し) だけ。`baseURL` / `d.BaseURL` /
// `serverURL` は落とす —— どれも API のアドレスが入りうる。
func checkDashboardURLArguments(t *testing.T, root string) {
	t.Helper()

	files := goSourceFiles(t, filepath.Join(root, "server"))
	if len(files) < 100 {
		t.Fatalf("走査できた Go ファイルが %d 個しかない。走査が壊れている疑い", len(files))
	}
	// 読み込みは 1 回だけ。2 周すると数百ファイルを読み直して検査が数分かかる。
	srcs := make(map[string]string, len(files))
	for _, f := range files {
		srcs[f] = readGoFile(t, f)
	}

	sinks := map[string]dashboardSink{}
	declRe := regexp.MustCompile(`(?m)^func (\([^)]*\) )?(\w+)\(([^)]*)\)`)
	pkgRe := regexp.MustCompile(`(?m)^package (\w+)`)
	for _, f := range files {
		src := srcs[f]
		for _, m := range declRe.FindAllStringSubmatch(src, -1) {
			idx := paramIndex(m[3], "dashboardURL")
			if idx < 0 {
				continue
			}
			pkg := ""
			if pm := pkgRe.FindStringSubmatch(src); pm != nil {
				pkg = pm[1]
			}
			sinks[m[2]] = dashboardSink{index: idx, method: m[1] != "", pkg: pkg}
		}
	}
	if len(sinks) == 0 {
		t.Fatal("`dashboardURL string` を受け取る関数が 1 つも見つからない。" +
			"引数名を変えたなら、この検査の走査も一緒に直すこと " +
			"(名前で拾っているので、名前が変わると黙って 0 件になる)")
	}

	allowed := regexp.MustCompile(`(?i)frontend|dashboardURL$`)
	checked := 0
	for _, f := range files {
		src := srcs[f]
		for name, sink := range sinks {
			for _, c := range callArguments(src, name) {
				// **同名の別関数を巻き込まないこと。** `webhooks.NewDispatcher(pool)`
				// は通知の Dispatcher とは無関係で、名前だけが同じ。
				if !sink.method && c.qualifier != "" && c.qualifier != sink.pkg {
					continue
				}
				if sink.index >= len(c.args) {
					continue // 可変長・別シグネチャの同名関数
				}
				arg := strings.TrimSpace(c.args[sink.index])
				checked++
				if !allowed.MatchString(arg) {
					rel, _ := filepath.Rel(root, f)
					t.Errorf("%s: %s(...) のリンク起点に %q を渡している。"+
						"通知のリンクは人がブラウザで開く URL (FRONTEND_URL 由来) でなければならない —— "+
						"EDR_BASE_URL 由来の値は LIVE_RESPONSE_CALLBACK_URL の既定値も兼ねており "+
						"API のアドレスが入りうる", filepath.ToSlash(rel), name, arg)
				}
			}
		}
	}
	if checked < 2 {
		t.Fatalf("検査できた呼び出し箇所が %d 件しかない (期待: api / detection / CSPM)。"+
			"走査が壊れている疑い", checked)
	}
}

// paramIndex は Go の引数リストから名前の位置を返す。`a, b string` のような
// まとめ書きも展開する。見つからなければ -1。
func paramIndex(params, want string) int {
	if strings.TrimSpace(params) == "" {
		return -1
	}
	i := 0
	for _, group := range splitTopLevel(params) {
		fields := strings.Fields(strings.TrimSpace(group))
		if len(fields) == 0 {
			continue
		}
		// len==1 は「型を後続グループと共有する、名前だけの並び」。
		if fields[0] == want {
			return i
		}
		i++
	}
	return -1
}

// callArguments は src 中の `name(` 呼び出しを返す（宣言は除く）。
func callArguments(src, name string) []dashboardCall {
	var out []dashboardCall
	re := regexp.MustCompile(`(\w+\.)?\b` + regexp.QuoteMeta(name) + `\(`)
	for _, loc := range re.FindAllStringSubmatchIndex(src, -1) {
		// 宣言 (`func Name(` / `func (r T) Name(`) は呼び出しではない。
		lineStart := strings.LastIndex(src[:loc[0]], "\n") + 1
		if strings.HasPrefix(strings.TrimSpace(src[lineStart:loc[0]]), "func") {
			continue
		}
		body, ok := balancedArgs(src[loc[1]-1:])
		if !ok {
			continue
		}
		qual := ""
		if loc[2] >= 0 {
			qual = strings.TrimSuffix(src[loc[2]:loc[3]], ".")
		}
		out = append(out, dashboardCall{qualifier: qual, args: splitTopLevel(body)})
	}
	return out
}

// balancedArgs は先頭の `(` に対応する閉じ括弧までの中身を返す。
func balancedArgs(s string) (string, bool) {
	depth := 0
	for i, r := range s {
		switch r {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
			if depth == 0 {
				return s[1:i], true
			}
		}
	}
	return "", false
}

// splitTopLevel は深さ 0 のカンマで分割する。
func splitTopLevel(s string) []string {
	var out []string
	depth, start := 0, 0
	for i, r := range s {
		switch r {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if strings.TrimSpace(s[start:]) != "" {
		out = append(out, s[start:])
	}
	return out
}

// goSourceFiles は非テストの .go を集める（生成物は除く）。
func goSourceFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") ||
			strings.HasSuffix(path, "_test.go") ||
			strings.HasSuffix(path, ".pb.go") {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗: %s: %v", dir, err)
	}
	return files
}

func readGoFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("読み込みに失敗: %s: %v", path, err)
	}
	return string(b)
}

// envAssignment は environment ブロックから `KEY: value` の行を取り出す。
func envAssignment(env, key string) string {
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `:\s*(.*)$`)
	m := re.FindStringSubmatch(strings.ReplaceAll(env, "\r\n", "\n"))
	if m == nil {
		return ""
	}
	return m[1]
}

// defaultOfInterpolation は `${VAR:-default}` の default を返す。
func defaultOfInterpolation(line string) string {
	m := regexp.MustCompile(`\$\{[A-Z0-9_]+:-([^}]*)\}`).FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// frontendPublishedPort は compose の frontend サービスが公開するポートを返す。
//
// 公開先の IP が前に付く形（`"${FRONTEND_BIND:-127.0.0.1}:${FRONTEND_PORT:-3000}:3000"`
// や `"127.0.0.1:3000:3000"`）も読む。#1349 で付けたとき、IP を想定していなかった
// この走査が「読めない」で落ちた。
func frontendPublishedPort(t *testing.T, compose string) string {
	t.Helper()
	env := serviceEnvBlock(t, compose, "frontend")
	m := regexp.MustCompile(`-\s*"(?:[^"]*:)?\$\{FRONTEND_PORT:-(\d+)\}:\d+"`).FindStringSubmatch(env)
	if m == nil {
		// 素の `- "3000:3000"`（IP 付きの `- "127.0.0.1:3000:3000"`）も許す。
		m = regexp.MustCompile(`-\s*"(?:[^"]*:)?(\d+):\d+"`).FindStringSubmatch(env)
	}
	if m == nil {
		t.Fatal("compose の frontend サービスから公開ポートを読めない。この検査の走査が壊れている")
	}
	return m[1]
}
