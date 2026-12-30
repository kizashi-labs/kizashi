package envcheck

// **ホスト側の公開ポートを決める変数を、コンテナにも渡さない。**
//
// compose が `"${API_BIND}:${API_PORT:-8080}:8080"` と書いているとき、
// `API_PORT` は**ホスト側**のポートです。これを `environment` にも書くと、
// アプリがその値を**コンテナ内の listen ポート**として使うので、
// **1 つの変数が 2 つの意味を持ちます**。
//
// 実測 (2026-10-08): `API_PORT=8090 docker compose config` で三者が食い違った。
//
//	公開         host 8090 -> container 8080
//	env API_PORT 8090        ← cmd/api は getEnv("API_PORT","8080") で 8090 を listen
//	healthcheck  localhost:8080/healthz
//
// アプリは 8090 で待ち、公開は 8080 に向き、健全性検査は 8080 を叩いて失敗する。
// コンテナが unhealthy になり、`depends_on: service_healthy` の下流も起動しない。
// **`.env.example` に載っている変数を 8080 以外にするとスタックが上がらない。**
//
// 公開先を変えるのはホスト側だけでよく、コンテナ内は固定のままでよい。
// healthcheck と対応付けのコンテナ側がそう書かれているので、それに合わせる。

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// hostPortVarRe は `${VAR:-既定}:コンテナ側` の VAR を拾います。
//
// bind を前に置く書き方（`${API_BIND}:${API_PORT}:8080`）もあるので、
// 行全体ではなく**最後の 2 つ組**を見ます。
var hostPortVarRe = regexp.MustCompile(`[$][{]([A-Z0-9_]+)(?::-[^}]*)?[}]:([0-9]+)(?:/[a-z]+)?["']?\s*$`)

func TestHostPortVariablesAreNotPassedIntoContainers(t *testing.T) {
	// **列挙しません。** 最初は 3 ファイルを書き並べていましたが、
	// リポジトリには compose が 11 あり、**公開版 overlay を見ていませんでした**。
	// 走査範囲が狭いと、あるものを「無い」と言います。
	files := discoverComposeFiles(t)
	checked := 0
	for _, rel := range files {
		path := filepath.Join(repoRoot(t), rel)
		raw, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("%s を読めません: %v", rel, err)
		}
		for _, svc := range composeServices(string(raw)) {
			checked++
			for _, v := range svc.hostPortVars {
				if svc.envKeys[v] {
					t.Errorf("%s / %s: ホスト側の公開ポートを決める %s を "+
						"environment にも渡しています。**1 つの変数が 2 つの意味を持ちます**。"+
						"ホスト側を動かすとコンテナ内の listen も動き、対応付けと healthcheck の"+
						"コンテナ側が固定なので食い違います", rel, svc.name, v)
				}
			}
		}
	}
	// **走査が空を掘んでいないか。** 0 件を「問題なし」と読むのがこの種の検査の壊れ方。
	if checked < 20 {
		t.Fatalf("サービスを %d しか拾えません。**走査が壊れています**", checked)
	}
}

type composeSvc struct {
	name         string
	envKeys      map[string]bool
	hostPortVars []string
}

// composeServices は YAML を使わずに行を読みます。
//
// compose は `${VAR:-既定}` を含むので、YAML として解しても値は文字列のままで、
// 結局同じ正規表現が要る。依存を増やす意味がないので行で読む。
func composeServices(text string) []composeSvc {
	var out []composeSvc
	var cur *composeSvc
	section := ""
	inServices := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, " ")
		if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		// 列最左のキー（services: / volumes: など）
		if !strings.HasPrefix(line, " ") {
			inServices = strings.HasPrefix(line, "services:")
			cur = nil
			continue
		}
		if !inServices {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		trimmed := strings.TrimSpace(line)
		if indent == 2 && strings.HasSuffix(trimmed, ":") {
			out = append(out, composeSvc{name: strings.TrimSuffix(trimmed, ":"), envKeys: map[string]bool{}})
			cur = &out[len(out)-1]
			section = ""
			continue
		}
		if cur == nil {
			continue
		}
		if indent == 4 && strings.HasSuffix(trimmed, ":") {
			section = strings.TrimSuffix(trimmed, ":")
			continue
		}
		switch section {
		case "environment":
			entry := strings.TrimPrefix(trimmed, "- ")
			i := strings.IndexAny(entry, ":=")
			if i <= 0 {
				continue
			}
			name := strings.TrimSpace(entry[:i])
			value := strings.TrimSpace(entry[i+1:])
			// **値が同じ変数を参照しているときだけ**が害のある形。
			//
			// `API_PORT: ${API_PORT:-8080}` はホスト側の値がそのまま
			// コンテナ内の listen ポートになる。一方、リテラルの
			// `GRPC_PORT: 9090`（公開版 overlay の api）は、.env でホスト側を
			// 動かしてもコンテナ内は 9090 のままで、食い違いは起きない。
			// 名前だけで見るとそれを誤検知する。
			if strings.Contains(value, "${"+name) {
				cur.envKeys[name] = true
			}
		case "ports":
			if m := hostPortVarRe.FindStringSubmatch(trimmed); m != nil {
				cur.hostPortVars = append(cur.hostPortVars, m[1])
			}
		}
	}
	for i := range out {
		sort.Strings(out[i].hostPortVars)
	}
	return out
}

// discoverComposeFiles は git が知っている compose を全部返します。
//
// **ここを列挙にすると、新しい compose が黙って漏れます。**
func discoverComposeFiles(t *testing.T) []string {
	t.Helper()
	root := repoRoot(t)
	var out []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			if info != nil && info.IsDir() {
				base := info.Name()
				if base == ".git" || base == "node_modules" || base == ".claude" {
					return filepath.SkipDir
				}
			}
			return nil
		}
		base := info.Name()
		if !strings.HasSuffix(base, ".yml") && !strings.HasSuffix(base, ".yaml") {
			return nil
		}
		if !strings.Contains(base, "compose") {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatalf("compose を探せません: %v", err)
	}
	sort.Strings(out)
	if len(out) < 8 {
		t.Fatalf("compose が %d しか見つかりません。**探索が壊れています**: %v", len(out), out)
	}
	return out
}
