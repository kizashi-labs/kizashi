package casigner

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestComposeOnlyAPIHoldsTheCAKey fixes the wiring this package exists for:
// **CA の秘密鍵が届くコンテナは api だけ。**
//
// 以前は ingestion（9091 をインターネットに公開）が certs_data（ca.crt と
// ca.key）を載せ、CA_KEY_FILE を読んで自分で署名していた。prod の compose では
// 使いもしない detection まで ../certs を載せていた。コードから鍵の読み出しを
// 消しても、マウントが戻れば鍵はまたコンテナの中にある —— だから検査の対象は
// Go ではなく compose である。
//
// 判定の作り: 「どのサービスが危ないか」を列挙しない。**CA の置き場を compose
// 自身から割り出し**（api の CERT_DIR が指すマウント元）、api 以外がそれを
// 載せていないかを全 compose ファイルで見る。列挙を固定すると、サービスが
// 増えたときに検査の外に出る。
func TestComposeOnlyAPIHoldsTheCAKey(t *testing.T) {
	files := composeFiles(t)
	loaded := map[string]composeFile{}
	for _, f := range files {
		loaded[f] = loadCompose(t, f)
	}

	// 1) CA の置き場: api の CERT_DIR に載っているマウント元を、**全ファイルから**
	//    集める。override 用のファイル（docker-compose.prod.yml など）は api の
	//    CERT_DIR を持たないが、そこから ingestion にマウントを足すこともできる
	//    ので、置き場はファイルをまたいだ集合で持つ（名前付きボリュームは
	//    プロジェクト内で同じ名前なら同じもの）。
	holders := map[string]string{} // source -> where it was found
	var declaring int
	for _, f := range files {
		api, ok := loaded[f].Services["api"]
		if !ok {
			continue
		}
		certDir := api.env()["CERT_DIR"]
		if certDir == "" {
			continue
		}
		var found bool
		for _, v := range api.mounts() {
			if v.target == certDir {
				if _, seen := holders[normSource(f, v.source)]; !seen {
					holders[normSource(f, v.source)] = relToRepo(t, f)
				}
				found = true
			}
		}
		if !found {
			t.Errorf("%s: api の CERT_DIR（%s）に何も載っていない。CA の置き場を割り出せない", relToRepo(t, f), certDir)
		}
		declaring++
	}
	// 空振りの検出: 置き場が root・deploy/prod・OSS overlay の 3 か所から
	// 見つからなければ、それは緑ではない。
	if declaring < 2 || len(holders) == 0 {
		t.Fatalf("api の CERT_DIR から CA の置き場を割り出せた compose が %d 個しかない（%v）。"+
			"api の CERT_DIR の書き方が変わったか、走査の範囲が壊れていると、"+
			"この検査は何も見ずに緑になる", declaring, holders)
	}

	// 2) api 以外は、その置き場も、ca.key という名のファイルも載せない。
	var withIngestion int
	for _, f := range files {
		c := loaded[f]
		rel := relToRepo(t, f)
		if _, ok := c.Services["ingestion"]; ok {
			withIngestion++
		}
		for name, svc := range c.Services {
			if name == "api" {
				continue
			}
			if _, ok := svc.env()["CA_KEY_FILE"]; ok {
				t.Errorf("%s: サービス %q に CA_KEY_FILE がある。CA の秘密鍵を読むのは api だけ", rel, name)
			}
			for _, v := range svc.mounts() {
				src := normSource(f, v.source)
				if path.Base(src) == "ca.key" {
					t.Errorf("%s: サービス %q が ca.key を載せている（%s）", rel, name, v.raw)
				}
				if readOnlyHostRootAsNonRoot(svc, v) {
					// ホストの / を読み取り専用で載せる監視（node-exporter）。/ の中には
					// 必ず CA の置き場があるので祖先の判定では必ず当たるが、鍵は 0600 で、
					// root 以外のプロセスには読めない。守りは「root 以外で動くこと」なので、
					// それを compose に明示しているときだけ通す（イメージの既定には頼らない）。
					continue
				}
				for h, where := range holders {
					if src == h || isBindAncestor(src, h) {
						t.Errorf("%s: サービス %q が CA の置き場 %q（%s の api の CERT_DIR）を載せている（%s）。"+
							"そこには ca.key がある。署名は api の署名口（internal/casigner）に依頼すること",
							rel, name, h, where, v.raw)
					}
				}
			}
		}

		// 3) 署名口はホストに公開しない。
		for name, svc := range c.Services {
			for _, p := range svc.Ports {
				if publishesPort(p, "8092") {
					t.Errorf("%s: サービス %q が署名口の 8092 をホストに公開している（%v）。"+
						"内部ネットワーク専用で、守りが共有鍵だけになる", rel, name, p)
				}
			}
		}
	}
	if withIngestion < 2 {
		t.Fatalf("ingestion を含む compose が %d 個しか見つからない。走査の範囲が壊れている", withIngestion)
	}
}

// ─── compose の読み方 ──────────────────────────────────────────────

type composeFile struct {
	Services map[string]composeService `yaml:"services"`
}

type composeService struct {
	Environment any    `yaml:"environment"`
	Volumes     []any  `yaml:"volumes"`
	Ports       []any  `yaml:"ports"`
	User        string `yaml:"user"`
}

type mount struct{ source, target, raw string }

func (s composeService) env() map[string]string {
	out := map[string]string{}
	switch e := s.Environment.(type) {
	case map[string]any:
		for k, v := range e {
			if k == "<<" {
				continue
			}
			out[k] = fmt.Sprint(v)
		}
	case []any:
		for _, item := range e {
			k, v, _ := strings.Cut(fmt.Sprint(item), "=")
			out[k] = v
		}
	}
	return out
}

func (s composeService) mounts() []mount {
	var out []mount
	for _, v := range s.Volumes {
		switch m := v.(type) {
		case string:
			parts := strings.Split(m, ":")
			if len(parts) < 2 {
				continue // anonymous volume
			}
			out = append(out, mount{source: parts[0], target: parts[1], raw: m})
		case map[string]any:
			out = append(out, mount{
				source: fmt.Sprint(m["source"]), target: fmt.Sprint(m["target"]), raw: fmt.Sprint(m),
			})
		}
	}
	return out
}

// readOnlyHostRootAsNonRoot は「ホストの / を読み取り専用で載せ、root 以外の
// user を明示したサービス」かどうか。ca.key は 0600 なので、その条件なら読めない。
// user が無い・root（0 / "root"）・読み書き可能のどれかなら例外にしない。
func readOnlyHostRootAsNonRoot(svc composeService, v mount) bool {
	if path.Clean(v.source) != "/" {
		return false
	}
	ro := false
	for _, opt := range strings.Split(strings.TrimPrefix(v.raw, v.source+":"+v.target), ",") {
		if strings.TrimPrefix(opt, ":") == "ro" {
			ro = true
		}
	}
	if !ro {
		return false
	}
	u := strings.TrimSpace(svc.User)
	if u == "" {
		return false
	}
	uid := strings.SplitN(u, ":", 2)[0]
	return uid != "0" && uid != "root"
}

// normSource makes bind sources comparable across compose files: relative to
// the repo, slash-separated. Named volumes are returned as they are.
func normSource(composePath, src string) string {
	if !strings.HasPrefix(src, ".") && !strings.HasPrefix(src, "/") {
		return src
	}
	if strings.HasPrefix(src, "/") {
		return path.Clean(src)
	}
	// Windows ではリポジトリが C:\… にあるので、そのままでは置き場が "C:/…" になり、
	// ホストの "/" を載せたサービスとの祖先判定が成り立たない（何を変えても緑になる。
	// 2026-10-07 に node-exporter の例外で踏んだ）。ドライブ名を外して "/…" にそろえる。
	dir := filepath.Dir(composePath)
	dir = filepath.ToSlash(strings.TrimPrefix(dir, filepath.VolumeName(dir)))
	return path.Clean(dir + "/" + src)
}

// isBindAncestor: mounting a parent directory of the CA's bind source brings
// the CA along (../certs is inside ..). Named volumes have no ancestors.
func isBindAncestor(src, holder string) bool {
	if !strings.Contains(holder, "/") || !strings.Contains(src, "/") {
		return false
	}
	return strings.HasPrefix(holder, strings.TrimSuffix(src, "/")+"/")
}

var portRe = regexp.MustCompile(`(?:^|:)(\d+)(?:/tcp|/udp)?$`)

func publishesPort(p any, port string) bool {
	switch v := p.(type) {
	case map[string]any:
		return fmt.Sprint(v["target"]) == port
	default:
		s := strings.TrimSpace(fmt.Sprint(v))
		m := portRe.FindStringSubmatch(s)
		return m != nil && m[1] == port
	}
}

func loadCompose(t *testing.T, file string) composeFile {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("読み込みに失敗: %s: %v", file, err)
	}
	var c composeFile
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatalf("%s を YAML として読めません: %v", file, err)
	}
	return c
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, ".claude": true, ".next": true, "vendor": true}

// composeFiles finds every docker-compose*.yml / compose*.yml in the repo.
func composeFiles(t *testing.T) []string {
	t.Helper()
	root := repoRoot(t)
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		n := d.Name()
		if (strings.HasPrefix(n, "docker-compose") || strings.HasPrefix(n, "compose")) &&
			(strings.HasSuffix(n, ".yml") || strings.HasSuffix(n, ".yaml")) {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "docker-compose.yml")); err == nil {
			if _, err := os.Stat(filepath.Join(dir, "server", "go.mod")); err == nil {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("リポジトリのルートが見つかりません")
		}
		dir = parent
	}
}

func relToRepo(t *testing.T, p string) string {
	r, err := filepath.Rel(repoRoot(t), p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}
