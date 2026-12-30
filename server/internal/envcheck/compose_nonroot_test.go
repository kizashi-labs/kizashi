package envcheck

// **アプリのコンテナを root に戻さない・能力を戻さない**（2026-12-18 見直し B8）。
//
// compose は api と ingestion を `user: "0:0"` で動かしていた。ingestion は
// 9091 でインターネットに面しているのに cap_drop も no-new-privileges も無く、
// 乗っ取られればコンテナ内の root がそのまま手に入った。helm 側は非 root だった。
//
// いまの形:
//
//	api        入口（server/docker/api-entrypoint.sh）が root で起動し、書き込む
//	           置き場の持ち主を直して uid 10001 へ降りる。能力は CHOWN/SETUID/SETGID だけ
//	ingestion  イメージの既定（nobody）。能力なし
//	detection  イメージの既定（nobody）。能力なし
//	frontend   イメージの既定（nextjs）。能力なし
//
// updater は対象外（docker.sock を持つので uid を下げても守りにならない。
// compose の注記）。
//
// YAML として読むので、注記に同じ文字列があっても満たされない。

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
	"gopkg.in/yaml.v3"
)

// nonRootCapAdd — サービスごとに足してよい能力。ここに無いサービスは何も足さない。
var nonRootCapAdd = map[string][]string{
	"api":       {"CHOWN", "DAC_READ_SEARCH", "SETGID", "SETUID"},
	"ingestion": nil,
	"detection": nil,
	"frontend":  nil,
}

type composeHardening struct {
	User        string   `yaml:"user"`
	CapDrop     []string `yaml:"cap_drop"`
	CapAdd      []string `yaml:"cap_add"`
	SecurityOpt []string `yaml:"security_opt"`
	Privileged  bool     `yaml:"privileged"`
}

func checkComposeHardening(rel string, b []byte) []string {
	var doc struct {
		Services map[string]composeHardening `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return []string{rel + " を YAML として読めません: " + err.Error()}
	}
	var bad []string
	names := make([]string, 0, len(nonRootCapAdd))
	for n := range nonRootCapAdd {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		svc, ok := doc.Services[name]
		if !ok {
			bad = append(bad, rel+": サービス "+name+" がありません（名前が変わったならこの表も直す）")
			continue
		}
		u := strings.TrimSpace(svc.User)
		if u == "0" || u == "root" || strings.HasPrefix(u, "0:") || strings.HasPrefix(u, "root:") {
			bad = append(bad, rel+": "+name+" が user: "+u+"（root）で動きます")
		}
		if name == "api" && u != "" {
			bad = append(bad, rel+": api に user: "+u+" があります。入口が既存ボリュームの持ち主を直せなくなります（api-entrypoint.sh の注記）")
		}
		if svc.Privileged {
			bad = append(bad, rel+": "+name+" が privileged です")
		}
		if !containsFold(svc.CapDrop, "ALL") {
			bad = append(bad, rel+": "+name+" に cap_drop: [ALL] がありません")
		}
		if !containsFold(svc.SecurityOpt, "no-new-privileges:true") {
			bad = append(bad, rel+": "+name+" に security_opt: [no-new-privileges:true] がありません")
		}
		allowed := map[string]bool{}
		for _, c := range nonRootCapAdd[name] {
			allowed[c] = true
		}
		for _, c := range svc.CapAdd {
			c = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
			if !allowed[c] {
				bad = append(bad, rel+": "+name+" が能力 "+c+" を足しています")
			}
		}
	}
	return bad
}

func containsFold(xs []string, want string) bool {
	for _, x := range xs {
		if strings.EqualFold(strings.TrimSpace(x), want) {
			return true
		}
	}
	return false
}

func TestComposeAppServicesAreNotRoot(t *testing.T) {
	root := repoRoot(t)
	// overlay は公開版（Kizashi）には無い（make-snapshot.sh が scripts/public-snapshot を
	// 外し、中身が docker-compose.yml に置き換わる）。本流では在ることを求める。
	files := []string{"docker-compose.yml"}
	overlay := "scripts/public-snapshot/overlay/docker-compose.yml"
	if _, err := os.Stat(filepath.Join(root, "scripts", "public-snapshot")); err == nil {
		files = append(files, overlay)
	}
	for _, rel := range files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- repo 内の compose
		if err != nil {
			t.Fatalf("%s を読めません: %v", rel, err)
		}
		for _, msg := range checkComposeHardening(rel, b) {
			t.Error(msg)
		}
	}
}

// api イメージの入口が、降りてから api-server を起動していること。
// 入口を外して ENTRYPOINT を /api-server に戻すと、compose に user: が無いので
// api-server が root で動く。
func TestAPIImageDropsToNonRoot(t *testing.T) {
	root := repoRoot(t)
	df, err := srcscan.ReadCodeOf(filepath.Join(root, "server", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	stage := dockerStage(df, "api")
	if stage == "" {
		t.Fatal("server/Dockerfile に api のステージがありません")
	}
	if !strings.Contains(stage, `ENTRYPOINT ["/api-entrypoint.sh"]`) {
		t.Error(`api のステージの ENTRYPOINT が /api-entrypoint.sh ではありません`)
	}
	if !strings.Contains(stage, "adduser") || !strings.Contains(stage, "-u 10001") {
		t.Error("api のステージが uid 10001 の利用者を作っていません")
	}
	sh, err := srcscan.ReadCodeOf(filepath.Join(root, "server", "docker", "api-entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sh, `exec su-exec "$APP_USER" /api-server`) {
		t.Error("api-entrypoint.sh が su-exec で降りてから api-server を exec していません")
	}
	// 子を先に直すこと。DAC_OVERRIDE の無い root は、持ち主を 10001 へ渡した 0700 の
	// ディレクトリにもう入れず、中の ca.key が root 0600 のまま残る（Codex の指摘）。
	if !strings.Contains(sh, "find \"$d\" -xdev -depth") {
		t.Error("api-entrypoint.sh の find に -depth がありません。親を先に渡すと子を直せません")
	}
	// api-server を直に exec してよいのは、root 以外で起動されたときだけ。
	if strings.Count(sh, "exec /api-server") != 1 || !strings.Contains(sh, `if [ "$(id -u)" != "0" ]; then`+"\n\texec /api-server") {
		t.Error("api-entrypoint.sh が root のまま api-server を exec する経路を持っています")
	}
}

// dockerStage は `FROM ... AS <name>` から次の FROM の手前までを返す。
func dockerStage(df, name string) string {
	lines := strings.Split(df, "\n")
	start := -1
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) >= 4 && strings.EqualFold(f[0], "FROM") && strings.EqualFold(f[len(f)-2], "AS") {
			if start >= 0 {
				return strings.Join(lines[start:i], "\n")
			}
			if f[len(f)-1] == name {
				start = i
			}
		}
	}
	if start >= 0 {
		return strings.Join(lines[start:], "\n")
	}
	return ""
}

// 検査そのものが当たることを、固定の compose で確かめる（直したから 0 件と、
// 当たらないから 0 件を分けるため）。
func TestComposeHardeningRuleFires(t *testing.T) {
	good := `
services:
  api:
    cap_drop: [ALL]
    cap_add: [CHOWN, DAC_READ_SEARCH, SETUID, SETGID]
    security_opt: ["no-new-privileges:true"]
  ingestion:
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
  detection:
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
  frontend:
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
`
	if bad := checkComposeHardening("good", []byte(good)); len(bad) != 0 {
		t.Fatalf("正しい形で落ちます: %v", bad)
	}
	cases := map[string]string{
		"ingestion が root": strings.Replace(good, "  ingestion:\n", "  ingestion:\n    user: \"0:0\"\n", 1),
		"api に user":       strings.Replace(good, "  api:\n", "  api:\n    user: \"10001:10001\"\n", 1),
		"cap_drop が無い":     strings.Replace(good, "  detection:\n    cap_drop: [ALL]\n", "  detection:\n", 1),
		"nnp が無い":          strings.Replace(good, "  frontend:\n    cap_drop: [ALL]\n    security_opt: [\"no-new-privileges:true\"]\n", "  frontend:\n    cap_drop: [ALL]\n", 1),
		"能力を足す":            strings.Replace(good, "cap_add: [CHOWN, DAC_READ_SEARCH, SETUID, SETGID]", "cap_add: [CHOWN, SETUID, SETGID, SYS_ADMIN]", 1),
		"ingestion に能力":    strings.Replace(good, "  ingestion:\n    cap_drop: [ALL]\n", "  ingestion:\n    cap_drop: [ALL]\n    cap_add: [NET_BIND_SERVICE]\n", 1),
		"サービスが消えた":         strings.Replace(good, "  frontend:", "  web:", 1),
	}
	for name, y := range cases {
		if y == good {
			t.Fatalf("%s: 置き換えが当たっていません（試験の作りが壊れています）", name)
		}
		if bad := checkComposeHardening(name, []byte(y)); len(bad) == 0 {
			t.Errorf("%s: 検査が当たりません", name)
		}
	}
}
