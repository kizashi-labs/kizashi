package envcheck

import (
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestIngestionGetsNoOwnerCredentials fixes what the internet-facing ingestion
// service may hold: its own least-privilege database login, and nothing else
// secret.
//
// 2026-11-22 に検証 EC2 で実測した状態:
//
//   - ingestion の環境に PGPASSWORD（スーパーユーザ edr のパスワード）と edr の
//     DATABASE_URL があった。乗っ取られれば RLS も権限も無意味
//   - deploy/docker-compose.prod.yml は env_file: .env.prod を丸ごと渡しており、
//     JWT_SECRET・ADMIN_PASSWORD・MDM_MASTER_KEY・Stripe / AWS / SMTP の秘密まで届いた
//
// いまは専用ロール edr_ingest（migration 560）で繋ぎ、パスワードは api が共有
// ボリュームに置いたファイルから読む（cmd/ingestion/dburl.go）。この検査は
// compose がそこから戻らないことを固定する:
//
//   - env_file を持たない（中身をこのファイルから読めないので、渡しているものを確かめられない）
//   - 秘密の形をした変数（PASSWORD / SECRET / TOKEN / _KEY）を持たない。ファイルの場所
//     （…_FILE）は秘密ではないので許す
//   - postgres の DSN は edr_ingest のものだけで、パスワードを含まない
//   - INGEST_DATABASE_URL で edr_ingest に繋ぐ
//   - パスワードを置くボリューム（ca_signer）は ingestion では読み取りのみ。
//     書けるのは api だけ
//
// 判定はサービス名 ingestion を持つ compose を全部歩いて行う。
func TestIngestionGetsNoOwnerCredentials(t *testing.T) {
	root := ingestDBRepoRoot(t)
	files := ingestDBComposeFiles(t, root)
	secretKey := regexp.MustCompile(`PASSWORD|SECRET|TOKEN|_KEY$|^PG`)

	var checked int
	for _, f := range files {
		c := ingestDBLoad(t, f)
		ing, ok := c.Services["ingestion"]
		if !ok {
			continue
		}
		rel, _ := filepath.Rel(root, f)
		rel = filepath.ToSlash(rel)
		// override 用のファイル（image だけを差し替えるもの）は environment を
		// 持たない。持っていれば、ベースと同じ規則で見る。
		if ing.Environment == nil && len(ing.envFileList()) == 0 && len(ing.Volumes) == 0 {
			continue
		}
		checked++

		if ef := ing.envFileList(); len(ef) > 0 {
			t.Errorf("%s: ingestion が env_file %v を取り込んでいる。中身を丸ごと渡すので、秘密が混ざっても"+
				"このファイルからは分からない（.env.prod には JWT_SECRET やスーパーユーザのパスワードがある）。"+
				"ingestion が読む変数だけを environment に書くこと", rel, ef)
		}

		env := ing.env()
		for k, v := range env {
			if secretKey.MatchString(k) && !strings.HasSuffix(k, "_FILE") {
				t.Errorf("%s: ingestion に %s が渡っている。ingestion は 9091 でインターネットに面しているので、"+
					"秘密は渡さない（DB は edr_ingest のパスワードをファイルで受け取る）", rel, k)
			}
			if strings.Contains(v, "postgres://") || strings.Contains(v, "postgresql://") {
				u, err := url.Parse(v)
				if err != nil || u.User == nil {
					t.Errorf("%s: ingestion の %s の DSN を読めない: %q", rel, k, v)
					continue
				}
				if u.User.Username() != "edr_ingest" {
					t.Errorf("%s: ingestion の %s が %s で繋ぐ DSN になっている。ingestion が繋いでよいのは "+
						"最小権限ロール edr_ingest だけ（migration 560）", rel, k, u.User.Username())
				}
				if _, has := u.User.Password(); has {
					t.Errorf("%s: ingestion の %s にパスワードが入っている（api が置くファイルから読む）", rel, k)
				}
			}
		}
		if dsn := env["INGEST_DATABASE_URL"]; dsn == "" {
			t.Errorf("%s: ingestion に INGEST_DATABASE_URL が無い。無いと ingestion は以前の広い権限の経路"+
				"（DATABASE_URL）に戻ろうとする", rel)
		}

		var mountsSecret bool
		for _, m := range ing.mounts() {
			if m.source == "ca_signer" {
				mountsSecret = true
				if !m.readOnly {
					t.Errorf("%s: ingestion が ca_signer を書き込み可で載せている（%s）。パスワードを書けるのは api だけ", rel, m.raw)
				}
			}
		}
		if !mountsSecret {
			t.Errorf("%s: ingestion が ca_signer を載せていない。edr_ingest のパスワードを受け取れない", rel)
		}

		// ca_signer を書き込み可で載せてよいのは api だけ。
		for name, svc := range c.Services {
			if name == "api" || name == "ingestion" {
				continue
			}
			for _, m := range svc.mounts() {
				if m.source == "ca_signer" {
					t.Errorf("%s: %s が ca_signer を載せている。edr_ingest のパスワードと署名口の共有鍵が入っている", rel, name)
				}
			}
		}
	}
	// 空振りの検出: root・deploy/prod・OSS overlay の 3 つは必ず見る。
	if checked < 2 {
		t.Fatalf("ingestion の定義を見た compose が %d 個しかない（3 個以上のはず）。走査が壊れている", checked)
	}
}

type ingestDBCompose struct {
	Services map[string]ingestDBService `yaml:"services"`
}

type ingestDBService struct {
	Environment any   `yaml:"environment"`
	EnvFile     any   `yaml:"env_file"`
	Volumes     []any `yaml:"volumes"`
}

type ingestDBMount struct {
	source, raw string
	readOnly    bool
}

func (s ingestDBService) env() map[string]string {
	out := map[string]string{}
	switch e := s.Environment.(type) {
	case map[string]any:
		for k, v := range e {
			if k == "<<" {
				// anchor の継承（common-env）。中身も同じ規則で見る。
				if m, ok := v.(map[string]any); ok {
					for k2, v2 := range m {
						out[k2] = fmt.Sprint(v2)
					}
				}
				continue
			}
			if v == nil {
				out[k] = ""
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

func (s ingestDBService) mounts() []ingestDBMount {
	var out []ingestDBMount
	for _, v := range s.Volumes {
		switch m := v.(type) {
		case string:
			parts := strings.Split(m, ":")
			if len(parts) < 2 {
				continue
			}
			out = append(out, ingestDBMount{source: parts[0], raw: m,
				readOnly: len(parts) >= 3 && strings.Contains(parts[2], "ro")})
		case map[string]any:
			ro, _ := m["read_only"].(bool)
			out = append(out, ingestDBMount{source: fmt.Sprint(m["source"]), raw: fmt.Sprint(m), readOnly: ro})
		}
	}
	return out
}

// ingestDBLoad parses a compose file, expanding YAML anchors (common-env).
func ingestDBLoad(t *testing.T, file string) ingestDBCompose {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%s を読めません: %v", file, err)
	}
	var c ingestDBCompose
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatalf("%s を YAML として読めません: %v", file, err)
	}
	return c
}

func (s ingestDBService) envFileList() []string {
	switch v := s.EnvFile.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	return nil
}

func ingestDBComposeFiles(t *testing.T, root string) []string {
	t.Helper()
	skip := map[string]bool{".git": true, "node_modules": true, ".claude": true, ".next": true, "vendor": true}
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] {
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

func ingestDBRepoRoot(t *testing.T) string {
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
