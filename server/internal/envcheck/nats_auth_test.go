package envcheck

// **NATS には資格が要り、commands.> に publish できるのは api だけ。**
//
// 2026-12-18 の見直し A1 まで、NATS は `--js` だけで起動して認証が無かった。
// ingestion は commands.> を購読して端末へ中継するので、内部網の 1 コンテナ
// （frontend・grafana・各 exporter）か、ホスト上で 127.0.0.1:4222 に届く者が
// 1 通 publish するだけで全端末に isolate・kill_process・live response を流せた。
//
// この検査は、NATS の 3 台を持つ compose（本体と公開版の overlay）について
// 次を固定する:
//
//   - nats-1〜3 は deploy/nats/nats.conf を読み、クラスタの引数（--cluster /
//     --routes）を CLI に渡さない。渡すと設定ファイルのルートの資格を上書きして
//     消し、資格なしのノードが経路として入れる（2026-12-18 に手元の 3 台で実測）
//   - nats-1〜3 の資格の環境変数は `${…:?}`（既定値のまま上がらない）
//   - NATS_URL を持つサービスは、NATS_USER と NATS_PASSWORD_FILE を持ち、
//     対応する secrets を載せる。NATS_USER はサービスと一致し、api を名乗るのは api だけ
//   - frontend は内部網に居ない（NATS・postgres へ直接届かせない）
//   - deploy/nats/auth.conf で、api 以外の利用者は commands.> と
//     ストリームの作成・変更を publish の deny に持つ

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
	"gopkg.in/yaml.v3"
)

// natsComposeFiles — NATS の 3 台を定義する compose。増えたらここに足す
// （足さないと下の検査が「nats-1 を持つのに見ていない」で落ちる）。
var natsComposeFiles = []string{
	"docker-compose.yml",
}

// natsServiceUser — NATS に繋ぐサービスと、名乗ってよい利用者。
var natsServiceUser = map[string]string{
	"api":       "api",
	"ingestion": "ingestion",
	"detection": "detection",
}

type natsCompose struct {
	Services map[string]natsService `yaml:"services"`
	Secrets  map[string]any         `yaml:"secrets"`
}

type natsService struct {
	Command     any   `yaml:"command"`
	Environment any   `yaml:"environment"`
	Volumes     []any `yaml:"volumes"`
	Secrets     []any `yaml:"secrets"`
	Networks    any   `yaml:"networks"`
}

func (s natsService) env() map[string]string {
	return ingestDBService{Environment: s.Environment}.env()
}

func (s natsService) commandArgs() []string {
	switch v := s.Command.(type) {
	case string:
		return strings.Fields(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	return nil
}

func (s natsService) secretNames() map[string]bool {
	out := map[string]bool{}
	for _, x := range s.Secrets {
		switch v := x.(type) {
		case string:
			out[v] = true
		case map[string]any:
			out[fmt.Sprint(v["source"])] = true
		}
	}
	return out
}

func (s natsService) networkNames() []string {
	switch v := s.Networks.(type) {
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
		return out
	case map[string]any:
		var out []string
		for k := range v {
			out = append(out, k)
		}
		return out
	}
	return nil
}

var requiredVar = regexp.MustCompile(`^\$\{([A-Z0-9_]+):\?[^}]*\}$`)

func TestNATSRequiresCredentialsAndOnlyAPICanCommand(t *testing.T) {
	root := repoRoot(t)

	// 走査の漏れ: nats-1 を持つ compose は全部この表に載っていること。
	listed := map[string]bool{}
	for _, f := range natsComposeFiles {
		listed[f] = true
	}
	for _, f := range ingestDBComposeFiles(t, root) {
		rel, _ := filepath.Rel(root, f)
		rel = filepath.ToSlash(rel)
		c := natsLoad(t, f)
		if _, ok := c.Services["nats-1"]; ok && c.Services["nats-1"].Command != nil && !listed[rel] {
			t.Errorf("%s が nats-1 を定義しているのに natsComposeFiles に無い。資格の検査が届かない", rel)
		}
	}

	for _, rel := range natsComposeFiles {
		c := natsLoad(t, filepath.Join(root, filepath.FromSlash(rel)))

		for _, n := range []string{"nats-1", "nats-2", "nats-3"} {
			svc, ok := c.Services[n]
			if !ok {
				t.Errorf("%s: %s が無い", rel, n)
				continue
			}
			args := svc.commandArgs()
			joined := strings.Join(args, " ")
			if !strings.Contains(joined, "-c /etc/nats-edr/nats.conf") {
				t.Errorf("%s: %s が deploy/nats/nats.conf を読んでいない（command=%v）。認証が掛からない", rel, n, args)
			}
			for _, a := range args {
				if a == "--cluster" || a == "--routes" || strings.HasPrefix(a, "--cluster=") || strings.HasPrefix(a, "--routes=") {
					t.Errorf("%s: %s の command に %s がある。設定ファイルのルートの資格を上書きして消し、"+
						"資格なしのノードが経路として入れる（2026-12-18 実測）", rel, n, a)
				}
			}
			var mounted bool
			for _, v := range svc.Volumes {
				if s, ok := v.(string); ok && strings.HasPrefix(s, "./deploy/nats:/etc/nats-edr") {
					mounted = true
				}
			}
			if !mounted {
				t.Errorf("%s: %s が ./deploy/nats を /etc/nats-edr に載せていない", rel, n)
			}
			env := svc.env()
			for _, k := range []string{"NATS_API_PASSWORD", "NATS_INGESTION_PASSWORD", "NATS_DETECTION_PASSWORD", "NATS_CLUSTER_PASSWORD"} {
				m := requiredVar.FindStringSubmatch(env[k])
				if m == nil || m[1] != k {
					t.Errorf("%s: %s の %s が `${%s:?…}` になっていない（%q）。既定値や空のまま上がる", rel, n, k, k, env[k])
				}
			}
			for i := 1; i <= 3; i++ {
				k := fmt.Sprintf("NATS_ROUTE_%d", i)
				want := fmt.Sprintf("@nats-%d:6222", i)
				if v := env[k]; !strings.HasPrefix(v, "nats-route://route:${NATS_CLUSTER_PASSWORD:?") || !strings.HasSuffix(v, want) {
					t.Errorf("%s: %s の %s が資格つきのルート URL になっていない（%q）", rel, n, k, v)
				}
			}
		}

		var sawAPI bool
		for name, svc := range c.Services {
			env := svc.env()
			if _, uses := env["NATS_URL"]; !uses {
				continue
			}
			want, known := natsServiceUser[name]
			if !known {
				t.Errorf("%s: %s が NATS_URL を持つが、natsServiceUser に無い。資格と権限を決めてから足すこと", rel, name)
				continue
			}
			if got := env["NATS_USER"]; got != want {
				t.Errorf("%s: %s の NATS_USER が %q（%q であること）。api を名乗れるのは api だけ", rel, name, got, want)
			}
			if got := env["NATS_USER"]; got == "api" {
				sawAPI = true
			}
			if _, has := env["NATS_PASSWORD"]; has {
				t.Errorf("%s: %s が NATS_PASSWORD を環境で受けている。NATS_PASSWORD_FILE（secrets）で渡すこと", rel, name)
			}
			secret := "nats_" + want + "_password"
			if got := env["NATS_PASSWORD_FILE"]; got != "/run/secrets/"+secret {
				t.Errorf("%s: %s の NATS_PASSWORD_FILE が %q（/run/secrets/%s であること）", rel, name, got, secret)
			}
			if !svc.secretNames()[secret] {
				t.Errorf("%s: %s が secrets に %s を載せていない", rel, name, secret)
			}
			if _, ok := c.Secrets[secret]; !ok {
				t.Errorf("%s: 最上位の secrets に %s が無い", rel, secret)
			}
		}
		if !sawAPI {
			t.Errorf("%s: NATS_USER=api のサービスが無い。走査が壊れている", rel)
		}

		if fe, ok := c.Services["frontend"]; ok {
			for _, nw := range fe.networkNames() {
				if strings.HasSuffix(nw, "-internal") {
					t.Errorf("%s: frontend が内部網 %s に居る。frontend が話す相手は api だけで、api は外側の網にも居る。"+
						"内部網に居ると frontend の 1 つの脆弱性から NATS・postgres へ直接届く", rel, nw)
				}
			}
		} else {
			t.Errorf("%s: frontend が無い。走査が壊れている", rel)
		}
	}
}

// deploy/nats/auth.conf: api 以外の利用者は commands.> とストリームの作成・変更を
// publish できない。注記は落として読む（注記に同じ文字列があっても満たされない）。
func TestNATSAuthConfOnlyAPICanCommand(t *testing.T) {
	root := repoRoot(t)
	code, err := srcscan.ReadCodeOf(filepath.Join(root, "deploy", "nats", "auth.conf"))
	if err != nil {
		t.Fatal(err)
	}
	users := natsConfUsers(code)
	if len(users) < 3 {
		t.Fatalf("auth.conf から利用者を %d 人しか読めない（api・ingestion・detection の 3 人のはず）。走査が壊れている", len(users))
	}
	mustDeny := []string{
		"commands.>",
		"$JS.API.STREAM.CREATE.>",
		"$JS.API.STREAM.UPDATE.>",
		"$JS.API.STREAM.DELETE.>",
		// SNAPSHOT は deliver_subject へサーバ自身が中身を送るので、購読の制限を通らない
		"$JS.API.STREAM.SNAPSHOT.>",
	}
	for name, body := range users {
		if !strings.Contains(body, "password: $NATS_"+strings.ToUpper(name)+"_PASSWORD") {
			t.Errorf("auth.conf: %s のパスワードが $NATS_%s_PASSWORD から読まれていない", name, strings.ToUpper(name))
		}
		if name == "api" {
			continue
		}
		deny := natsConfList(body, "publish", "deny")
		for _, d := range mustDeny {
			if !deny[d] {
				t.Errorf("auth.conf: %s の publish の deny に %q が無い。api 以外がコマンドを出せる"+
					"（ストリームを作れる資格は RePublish で commands.> の deny を迂回できる）", name, d)
			}
		}
		// 他のサービスの受信箱（natsstream.InboxPrefix）を購読させない。
		subDeny := natsConfList(body, "subscribe", "deny")
		for other := range users {
			if other == name {
				continue
			}
			if want := "_INBOX_" + other + ".>"; !subDeny[want] {
				t.Errorf("auth.conf: %s の subscribe の deny に %q が無い。%s への応答を読める", name, want, other)
			}
		}
		allow := natsConfList(body, "publish", "allow")
		if len(allow) == 0 {
			t.Errorf("auth.conf: %s に publish の allow が無い（permissions が読めていない）", name)
		}
	}
	// detection は commands も、既定の受信箱（ingestion-bridge の配送先が残る）も読めない。
	if d, ok := users["detection"]; ok {
		subDeny := natsConfList(d, "subscribe", "deny")
		for _, want := range []string{"commands.>", "_INBOX.>"} {
			if !subDeny[want] {
				t.Errorf("auth.conf: detection の subscribe の deny に %q が無い", want)
			}
		}
		pubDeny := natsConfList(d, "publish", "deny")
		for _, want := range []string{"$JS.API.CONSUMER.*.COMMANDS.>", "$JS.API.STREAM.MSG.GET.COMMANDS", "$JS.API.DIRECT.GET.COMMANDS.>"} {
			if !pubDeny[want] {
				t.Errorf("auth.conf: detection の publish の deny に %q が無い。COMMANDS の中身を読める", want)
			}
		}
	}
	if _, ok := users["api"]; !ok {
		t.Error("auth.conf: api の利用者が無い")
	}
	for name := range users {
		known := false
		for _, u := range natsServiceUser {
			if u == name {
				known = true
			}
		}
		if !known {
			t.Errorf("auth.conf: 利用者 %s を名乗るサービスが無い（natsServiceUser）。使われない資格は外すこと", name)
		}
	}
	// 負の対照: 判定が「deny が見つからない」を拾えること。
	if got := natsConfList("user: x\npermissions: { publish: { allow: [\">\"] } }", "publish", "deny"); len(got) != 0 {
		t.Fatalf("natsConfList が無い deny を読んだ: %v", got)
	}

	// nats.conf: ルートに資格を掛け、ルートは資格を埋めた環境変数から読む。
	nc, err := srcscan.ReadCodeOf(filepath.Join(root, "deploy", "nats", "nats.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"include ./auth.conf", "password: $NATS_CLUSTER_PASSWORD", "$NATS_ROUTE_1", "$NATS_ROUTE_2", "$NATS_ROUTE_3"} {
		if !strings.Contains(nc, want) {
			t.Errorf("deploy/nats/nats.conf に %q が無い", want)
		}
	}
}

var natsUserRe = regexp.MustCompile(`(?m)^\s*user:\s*([A-Za-z0-9_-]+)\s*$`)

// natsConfUsers は authorization の users を、利用者名 → その利用者の定義の本文に分ける。
func natsConfUsers(code string) map[string]string {
	out := map[string]string{}
	idx := natsUserRe.FindAllStringSubmatchIndex(code, -1)
	for i, m := range idx {
		end := len(code)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		out[code[m[2]:m[3]]] = code[m[0]:end]
	}
	return out
}

// natsConfList は body の中の `<section>: { … <key>: [ … ] }` の要素を返す。
func natsConfList(body, section, key string) map[string]bool {
	out := map[string]bool{}
	i := strings.Index(body, section+":")
	if i < 0 {
		return out
	}
	rest := body[i:]
	// 次の節（publish と subscribe は並ぶ）より先は見ない
	if j := strings.Index(rest[len(section)+1:], "subscribe:"); section == "publish" && j >= 0 {
		rest = rest[:len(section)+1+j]
	}
	k := strings.Index(rest, key+":")
	if k < 0 {
		return out
	}
	rest = rest[k:]
	open := strings.Index(rest, "[")
	closeIdx := strings.Index(rest, "]")
	if open < 0 || closeIdx < open {
		return out
	}
	for _, tok := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(rest[open:closeIdx], -1) {
		out[tok[1]] = true
	}
	return out
}

func natsLoad(t *testing.T, file string) natsCompose {
	t.Helper()
	b, err := os.ReadFile(file) // #nosec G304 -- リポジトリ内の compose
	if err != nil {
		t.Fatalf("%s を読めません: %v", file, err)
	}
	var c natsCompose
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatalf("%s を YAML として読めません: %v", file, err)
	}
	return c
}
