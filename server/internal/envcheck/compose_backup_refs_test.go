package envcheck

// **バックアップの compose が指す名前が、本体の compose に実在すること。**（見直し B6）
//
// deploy/backup/docker-compose.backup.yml は本体（docker-compose.yml）とは別の
// プロジェクトとして動き、本体が作ったネットワーク・コンテナを**名前で**指す。
// 2026-12-22 まで、この compose は一度も起動できなかった:
//
//	ネットワーク   edr-platform_default に加わる —— 本体はその網を作らない
//	定時実行       ofelia が edr-backup というコンテナを起こす —— どこにも無い
//	イメージ       素の postgres:16-alpine —— aws CLI が無く S3 へ送れない
//	起動の仕方     bash のスクリプトを sh で起こす
//
// CI はスクリプトをランナーの上で直に流すので（ci.yml の backup → restore）、
// compose を経由する経路は誰も起動していなかった。**名前のずれは起動しないと
// 見えない**ので、ここで静的に突き合わせる。YAML として読むので、注記に同じ
// 文字列があっても満たされない。スクリプトと Dockerfile は srcscan で注記を落とす。

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
	"gopkg.in/yaml.v3"
)

const backupComposeRel = "deploy/backup/docker-compose.backup.yml"

// 本体のプロジェクト名の既定。本体の compose は `name:` を持たないので、
// プロジェクト名は置いたディレクトリ名になる（手順書どおり clone すると edr-platform）。
const mainProjectDefault = "edr-platform"

type mainComposeDoc struct {
	Name     string `yaml:"name"`
	Services map[string]struct {
		ContainerName string    `yaml:"container_name"`
		Environment   yaml.Node `yaml:"environment"`
		Networks      yaml.Node `yaml:"networks"`
	} `yaml:"services"`
	Networks map[string]yaml.Node `yaml:"networks"`
}

type backupComposeDoc struct {
	Services map[string]struct {
		ContainerName string    `yaml:"container_name"`
		Environment   yaml.Node `yaml:"environment"`
		Networks      yaml.Node `yaml:"networks"`
		NetworkMode   string    `yaml:"network_mode"`
		DependsOn     yaml.Node `yaml:"depends_on"`
		Entrypoint    []string  `yaml:"entrypoint"`
		Command       []string  `yaml:"command"`
		Profiles      []string  `yaml:"profiles"`
		Volumes       []string  `yaml:"volumes"`
		Build         *struct {
			Context    string `yaml:"context"`
			Dockerfile string `yaml:"dockerfile"`
		} `yaml:"build"`
	} `yaml:"services"`
	Networks map[string]struct {
		External bool   `yaml:"external"`
		Name     string `yaml:"name"`
	} `yaml:"networks"`
}

// nodeKeys は、リスト（[a, b]）でもマップ（{a: …}）でも書ける欄の名前を返す。
func nodeKeys(n yaml.Node) []string {
	var out []string
	switch n.Kind {
	case yaml.SequenceNode:
		for _, c := range n.Content {
			out = append(out, c.Value)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			out = append(out, n.Content[i].Value)
		}
	}
	return out
}

// envOf は environment をマップで返す。マップ（`K: v`、`<<:` の合成を含む）でも
// リスト（`- K=v`）でも書ける。リストの `- K`（素通し）は値を持たないので
// passthrough に入れる。
func envOf(n yaml.Node) (env map[string]string, passthrough map[string]bool, err error) {
	env, passthrough = map[string]string{}, map[string]bool{}
	switch n.Kind {
	case 0:
	case yaml.MappingNode:
		err = n.Decode(&env)
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if k, v, ok := strings.Cut(c.Value, "="); ok {
				env[k] = v
			} else {
				passthrough[c.Value] = true
			}
		}
	default:
		err = fmt.Errorf("environment を読めません（行 %d）", n.Line)
	}
	return env, passthrough, err
}

var backupComposeVarRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}`)

// composeDefault は `${VAR:-既定}` を既定値で埋める（.env が無い＝配ったままの挙動）。
func composeDefault(s string) string {
	return backupComposeVarRe.ReplaceAllString(s, "$2")
}

// backupFiles は検査が読むファイルの読み方を差し替えられるようにする
// （検査が当たることを固定の中身で確かめるため）。
type backupFiles struct {
	main, backup []byte
	// read は deploy/backup/ からの相対名で、注記を落とした中身を返す。
	read func(name string) (string, error)
}

func checkBackupComposeRefs(f backupFiles) []string {
	var bad []string
	var m mainComposeDoc
	if err := yaml.Unmarshal(f.main, &m); err != nil {
		return []string{"docker-compose.yml を YAML として読めません: " + err.Error()}
	}
	var b backupComposeDoc
	if err := yaml.Unmarshal(f.backup, &b); err != nil {
		return []string{backupComposeRel + " を YAML として読めません: " + err.Error()}
	}

	// 本体のコンテナ名 → サービス名
	mainByContainer := map[string]string{}
	for name, s := range m.Services {
		if s.ContainerName != "" {
			mainByContainer[s.ContainerName] = name
		}
	}
	project := mainProjectDefault
	if m.Name != "" {
		project = m.Name
	}

	// 1. 外から加わるネットワークは、本体が作る網であること
	//    （external の name が「<本体のプロジェクト名>_<本体の網>」）
	backupNetToMain := map[string]string{}
	netNames := make([]string, 0, len(b.Networks))
	for k := range b.Networks {
		netNames = append(netNames, k)
	}
	sort.Strings(netNames)
	for _, k := range netNames {
		n := b.Networks[k]
		if !n.External {
			continue
		}
		if strings.Contains(n.Name, "COMPOSE_PROJECT_NAME") {
			bad = append(bad, fmt.Sprintf("%s: ネットワーク %s の名前が ${COMPOSE_PROJECT_NAME} を使っています。compose はこれを**このファイルの**プロジェクト名に置き換えます（本体の名前にはならない）", backupComposeRel, k))
			continue
		}
		name := composeDefault(n.Name)
		mainKey, ok := strings.CutPrefix(name, project+"_")
		if _, exists := m.Networks[mainKey]; !ok || !exists {
			keys := make([]string, 0, len(m.Networks))
			for mk := range m.Networks {
				keys = append(keys, project+"_"+mk)
			}
			sort.Strings(keys)
			bad = append(bad, fmt.Sprintf("%s: ネットワーク %s は %q に加わりますが、本体の compose はその網を作りません（作るのは %s）", backupComposeRel, k, name, strings.Join(keys, " / ")))
			continue
		}
		backupNetToMain[k] = mainKey
	}

	svcNames := make([]string, 0, len(b.Services))
	for k := range b.Services {
		svcNames = append(svcNames, k)
	}
	sort.Strings(svcNames)

	backupByContainer := map[string]string{}
	for _, name := range svcNames {
		if cn := b.Services[name].ContainerName; cn != "" {
			backupByContainer[cn] = name
		}
	}

	scriptUsesAWS := map[string]bool{}
	for _, name := range svcNames {
		s := b.Services[name]

		// 2. サービスが加わる網は、このファイルで宣言されていること
		joined := map[string]bool{}
		for _, n := range nodeKeys(s.Networks) {
			if _, ok := b.Networks[n]; !ok {
				bad = append(bad, fmt.Sprintf("%s: %s が宣言の無いネットワーク %s に加わります", backupComposeRel, name, n))
			}
			if mk, ok := backupNetToMain[n]; ok {
				joined[mk] = true
			}
		}

		// 3. DB の宛先は本体の DB のコンテナで、利用者と DB 名も本体と同じこと。
		//    そして DB が居る網に加わっていること
		env, pass, err := envOf(s.Environment)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%s: %s の environment を読めません: %v", backupComposeRel, name, err))
		}
		if raw, ok := env["DATABASE_URL"]; ok {
			bad = append(bad, checkBackupDSN(name, composeDefault(raw), m, mainByContainer, joined)...)
		} else if pass["DATABASE_URL"] {
			bad = append(bad, fmt.Sprintf("%s: %s の DATABASE_URL が素通し（- DATABASE_URL）で、本体の DB を指す既定値がありません。照合できず、未設定なら起動して止まります", backupComposeRel, name))
		}

		// 4. depends_on の先がこのファイルに在ること
		for _, d := range nodeKeys(s.DependsOn) {
			if _, ok := b.Services[d]; !ok {
				bad = append(bad, fmt.Sprintf("%s: %s の depends_on %s がこのファイルにありません", backupComposeRel, name, d))
			}
		}

		// 5. bash のスクリプトを bash で起こしていること
		args := append(append([]string{}, s.Entrypoint...), s.Command...)
		for _, a := range args {
			if !strings.HasPrefix(a, "/scripts/") || !strings.HasSuffix(a, ".sh") {
				continue
			}
			script := strings.TrimPrefix(a, "/scripts/")
			if !mountsBackupDir(s.Volumes) {
				bad = append(bad, fmt.Sprintf("%s: %s は %s を起こしますが、deploy/backup を /scripts に載せていません", backupComposeRel, name, a))
			}
			body, err := f.read(script)
			if err != nil {
				bad = append(bad, fmt.Sprintf("%s: %s が起こす %s を読めません: %v", backupComposeRel, name, script, err))
				continue
			}
			if first, _, _ := strings.Cut(body, "\n"); strings.Contains(first, "bash") && (len(args) == 0 || args[0] != "bash") {
				bad = append(bad, fmt.Sprintf("%s: %s は bash のスクリプト %s を %q で起こしています（alpine の sh は busybox ash で、[[ ]] や PIPESTATUS が効かない）", backupComposeRel, name, script, args[0]))
			}
			if strings.Contains(body, "aws s3 ") {
				scriptUsesAWS[name] = true
			}
		}

		// 6. aws を呼ぶスクリプトを動かすイメージに aws CLI が入っていること
		if scriptUsesAWS[name] {
			if s.Build == nil || s.Build.Dockerfile == "" {
				bad = append(bad, fmt.Sprintf("%s: %s は aws を呼ぶスクリプトを動かしますが、aws CLI を足すイメージ（build）がありません", backupComposeRel, name))
			} else if df, err := f.read(s.Build.Dockerfile); err != nil {
				bad = append(bad, fmt.Sprintf("%s: %s の %s を読めません: %v", backupComposeRel, name, s.Build.Dockerfile, err))
			} else if !dockerfileInstalls(df, "aws-cli") {
				bad = append(bad, fmt.Sprintf("%s: %s のイメージ（%s）が aws-cli を入れていません。BACKUP_DEST=s3 が「AWS CLI が見つかりません」で止まります", backupComposeRel, name, s.Build.Dockerfile))
			}
		}
	}

	// 7. ofelia が起こすコンテナが、このファイルのサービスの container_name であること。
	//    そして定時実行のサービスがそれを depends_on で作らせ、同じ profile で起きること
	ini, err := f.read("ofelia.ini")
	if err != nil {
		return append(bad, "deploy/backup/ofelia.ini を読めません: "+err.Error())
	}
	targets := ofeliaContainers(ini)
	if len(targets) == 0 {
		bad = append(bad, "deploy/backup/ofelia.ini に container = … の行がありません（読み方が変わったならこの検査も直す）")
	}
	for _, c := range targets {
		svc, ok := backupByContainer[c]
		if !ok {
			bad = append(bad, fmt.Sprintf("deploy/backup/ofelia.ini が起こすコンテナ %s は、%s のどのサービスの container_name でもありません", c, backupComposeRel))
			continue
		}
		for _, name := range svcNames {
			s := b.Services[name]
			if !containsFold(s.Profiles, "backup-scheduler") || name == svc {
				continue
			}
			if !containsFold(nodeKeys(s.DependsOn), svc) {
				bad = append(bad, fmt.Sprintf("%s: %s が %s を depends_on に持っていません。ofelia が起こすコンテナ %s が作られません", backupComposeRel, name, svc, c))
			}
			for _, p := range s.Profiles {
				if !containsFold(b.Services[svc].Profiles, p) {
					bad = append(bad, fmt.Sprintf("%s: %s の profile %s が %s にありません（--profile %s で起こすと依存先が無効のまま）", backupComposeRel, name, p, svc, p))
				}
			}
		}
	}
	return bad
}

func checkBackupDSN(svc, dsn string, m mainComposeDoc, mainByContainer map[string]string, joined map[string]bool) []string {
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		return []string{fmt.Sprintf("%s: %s の DATABASE_URL の既定値 %q を URL として読めません", backupComposeRel, svc, dsn)}
	}
	if _, has := u.User.Password(); has {
		return []string{fmt.Sprintf("%s: %s の DATABASE_URL にパスワードが埋まっています（PGPASSWORD で渡す）", backupComposeRel, svc)}
	}
	host := u.Hostname()
	mainSvc, ok := mainByContainer[host]
	if !ok {
		if _, isSvc := m.Services[host]; isSvc {
			mainSvc = host
		} else {
			return []string{fmt.Sprintf("%s: %s の DATABASE_URL の宛先 %s は、本体の compose のコンテナにもサービスにもありません", backupComposeRel, svc, host)}
		}
	}
	var bad []string
	env, _, err := envOf(m.Services[mainSvc].Environment)
	if err != nil {
		return []string{fmt.Sprintf("docker-compose.yml: %s の environment を読めません: %v", mainSvc, err)}
	}
	if want := env["POSTGRES_USER"]; want == "" || u.User.Username() != want {
		bad = append(bad, fmt.Sprintf("%s: %s の DATABASE_URL の利用者 %q が本体の %s の POSTGRES_USER（%q）と違います", backupComposeRel, svc, u.User.Username(), mainSvc, want))
	}
	if want, got := env["POSTGRES_DB"], strings.TrimPrefix(u.Path, "/"); want == "" || got != want {
		bad = append(bad, fmt.Sprintf("%s: %s の DATABASE_URL の DB %q が本体の %s の POSTGRES_DB（%q）と違います", backupComposeRel, svc, got, mainSvc, want))
	}
	reach := false
	for _, n := range nodeKeys(m.Services[mainSvc].Networks) {
		if joined[n] {
			reach = true
		}
	}
	if !reach {
		bad = append(bad, fmt.Sprintf("%s: %s は本体の %s（%s）が居る網（%s）に加わっていません。DB に届きません", backupComposeRel, svc, mainSvc, host, strings.Join(nodeKeys(m.Services[mainSvc].Networks), " / ")))
	}
	return bad
}

// mountsBackupDir は、deploy/backup（compose と同じディレクトリ）を /scripts に載せているかを返す。
func mountsBackupDir(vols []string) bool {
	for _, v := range vols {
		src, rest, _ := strings.Cut(v, ":")
		dst, _, _ := strings.Cut(rest, ":")
		if (src == "." || src == "./") && dst == "/scripts" {
			return true
		}
	}
	return false
}

// dockerfileInstalls は、RUN の行（継続行を含む）が pkg を入れているかを返す。
func dockerfileInstalls(df, pkg string) bool {
	inRun := false
	for _, l := range strings.Split(df, "\n") {
		t := strings.TrimSpace(l)
		if f := strings.Fields(t); len(f) > 0 && strings.EqualFold(f[0], "RUN") {
			inRun = true
		} else if f := strings.Fields(t); len(f) > 0 && isDockerInstruction(f[0]) {
			inRun = false
		}
		if inRun {
			for _, w := range strings.Fields(t) {
				if w == pkg {
					return true
				}
			}
		}
	}
	return false
}

func isDockerInstruction(w string) bool {
	switch strings.ToUpper(w) {
	case "FROM", "COPY", "ADD", "ENV", "ARG", "WORKDIR", "USER", "ENTRYPOINT", "CMD", "EXPOSE", "LABEL", "VOLUME", "HEALTHCHECK", "SHELL", "STOPSIGNAL", "ONBUILD":
		return true
	}
	return false
}

// ofeliaContainers は ofelia.ini の `container = <名前>` を返す。
func ofeliaContainers(ini string) []string {
	var out []string
	for _, l := range strings.Split(ini, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if ok && strings.TrimSpace(k) == "container" {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

func TestBackupComposeRefsExistInMainCompose(t *testing.T) {
	root := repoRoot(t)
	read := func(rel string) []byte {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- repo 内の compose
		if err != nil {
			t.Fatalf("%s を読めません: %v", rel, err)
		}
		return b
	}
	f := backupFiles{
		main:   read("docker-compose.yml"),
		backup: read(backupComposeRel),
		read: func(name string) (string, error) {
			return srcscan.ReadCodeOf(filepath.Join(root, "deploy", "backup", filepath.FromSlash(name)))
		},
	}
	for _, msg := range checkBackupComposeRefs(f) {
		t.Error(msg)
	}
}

// 検査そのものが当たることを、直す前の形で確かめる（直したから 0 件と、
// 当たらないから 0 件を分けるため）。
func TestBackupComposeRefsRuleFires(t *testing.T) {
	main := `
services:
  postgres:
    container_name: kizashi-postgres
    environment:
      POSTGRES_USER: edr
      POSTGRES_DB: edrplatform
    networks: [kizashi-internal]
networks:
  kizashi-internal:
    internal: true
  kizashi-external: {}
`
	// 2026-12-21 までの deploy/backup/docker-compose.backup.yml の形
	before := `
services:
  backup:
    image: postgres:16-alpine
    environment:
      - DATABASE_URL
    volumes:
      - ./:/scripts:ro
    command: ["sh", "/scripts/backup.sh"]
    profiles: [backup]
    networks: [edr-net]
  backup-scheduler:
    image: mcuadros/ofelia:latest
    depends_on: [backup]
    profiles: [backup-scheduler]
networks:
  edr-net:
    external: true
    name: edr-platform_default
`
	files := map[string]string{
		"backup.sh":  "#!/usr/bin/env bash\naws s3 cp a b\n",
		"ofelia.ini": "[job-run \"x\"]\ncontainer  = edr-backup\n",
	}
	read := func(n string) (string, error) {
		if s, ok := files[n]; ok {
			return s, nil
		}
		return "", os.ErrNotExist
	}
	got := strings.Join(checkBackupComposeRefs(backupFiles{main: []byte(main), backup: []byte(before), read: read}), "\n")
	for _, want := range []string{
		`"edr-platform_default" に加わりますが`,
		`bash のスクリプト backup.sh を "sh" で起こしています`,
		`aws CLI を足すイメージ（build）がありません`,
		`起こすコンテナ edr-backup は`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("直す前の形で %q が出ません。出たもの:\n%s", want, got)
		}
	}
	// DATABASE_URL が素通し（`- DATABASE_URL`）だと照合できない —— 黙らせないこと
	if !strings.Contains(got, "DATABASE_URL が素通し") {
		t.Errorf("素通しの DATABASE_URL を照合できたことにしています:\n%s", got)
	}

	// 宛先・利用者・網のずれ
	after := `
services:
  backup:
    container_name: kizashi-backup
    build: {context: ., dockerfile: Dockerfile.backup}
    environment:
      DATABASE_URL: ${BACKUP_DATABASE_URL:-postgresql://root@edr-postgres:5432/edr}
    volumes: ["./:/scripts:ro"]
    entrypoint: ["bash", "/scripts/backup.sh"]
    profiles: [backup]
    networks: [kizashi-external]
  backup-scheduler:
    image: mcuadros/ofelia:latest
    profiles: [backup-scheduler]
networks:
  kizashi-external:
    external: true
    name: ${COMPOSE_PROJECT_NAME:-edr-platform}_kizashi-external
`
	files["ofelia.ini"] = "container = kizashi-backup\n"
	files["Dockerfile.backup"] = "FROM postgres:16-alpine\n# aws-cli は入れない\nRUN apk add --no-cache bash\n"
	got = strings.Join(checkBackupComposeRefs(backupFiles{main: []byte(main), backup: []byte(after), read: read}), "\n")
	for _, want := range []string{
		`${COMPOSE_PROJECT_NAME} を使っています`,
		`宛先 edr-postgres は、本体の compose のコンテナにもサービスにもありません`,
		`aws-cli を入れていません`,
		`backup-scheduler が backup を depends_on に持っていません`,
		`backup-scheduler の profile backup-scheduler が backup にありません`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q が出ません。出たもの:\n%s", want, got)
		}
	}

	after = strings.Replace(after, "root@edr-postgres:5432/edr}", "root@kizashi-postgres:5432/edr}", 1)
	got = strings.Join(checkBackupComposeRefs(backupFiles{main: []byte(main), backup: []byte(after), read: read}), "\n")
	for _, want := range []string{
		`利用者 "root" が本体の postgres の POSTGRES_USER（"edr"）と違います`,
		`DB "edr" が本体の postgres の POSTGRES_DB（"edrplatform"）と違います`,
		`が居る網（kizashi-internal）に加わっていません`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q が出ません。出たもの:\n%s", want, got)
		}
	}
}
