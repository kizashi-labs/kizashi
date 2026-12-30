package envcheck

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

// 長く動かす compose は、どのサービスにもログの上限を付ける。
//
// Docker の json-file は既定で上限が無い。実測 (2026-12-28): 9 か月動かした手元の
// デモで postgres のログが 14GB に育ち、ディスクの残りが 20GB を切っていた。
// サービスを足したときに書き忘れても、動きは変わらないので誰も気づかない。
func TestComposeCapsEveryContainerLog(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	// 値はサービス数の下限（2026-12-28 時点: 15・8・7・6・4・3・11）。
	files := map[string]int{
		"docker-compose.yml":                      10, // 公開版では overlay の 11 個になる
		"deploy/docker-compose.prod.yml":          8,
		"deploy/docker-compose.demo.yml":          7,
		"deploy/docker-compose.monitoring.yml":    6,
		"deploy/backup/docker-compose.backup.yml": 4,
	}
	// 重ねて使うファイルでは、ここで足すサービスだけを見る（api はベース側の上限を継ぐ）。
	inherited := map[string]string{"docker-compose.darkweb.yml": "api"}
	files["docker-compose.darkweb.yml"] = 2
	if !exportedTree(t, root) {
		files["deploy/ci-runner/compose.yml"] = 6
		files["scripts/public-snapshot/overlay/docker-compose.yml"] = 10
		files["wazuh/docker-compose.wazuh.yml"] = 3 // 公開版には同梱しない
	}
	for f, floor := range files {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		missing, total := servicesWithoutLogCap(t, raw)
		if total < floor {
			t.Errorf("%s: サービスを %d 個しか読めませんでした（下限 %d）", f, total, floor)
		}
		for _, name := range missing {
			if inherited[f] == name {
				continue
			}
			t.Errorf("%s: %s のログに上限がありません（logging: *capped-logging を書いてください）", f, name)
		}
	}
}

func TestLogCapCheckNoticesMissingAndPartialCaps(t *testing.T) {
	missing, total := servicesWithoutLogCap(t, []byte(`
services:
  none: {image: a}
  size_only: {image: a, logging: {driver: json-file, options: {max-size: 20m}}}
  other_driver: {image: a, logging: {driver: syslog, options: {max-size: 20m, max-file: "5"}}}
  capped: {image: a, logging: {driver: json-file, options: {max-size: 20m, max-file: "5"}}}
`))
	if total != 4 || len(missing) != 3 {
		t.Errorf("上限の無い 3 個を見分けられません: %v（全 %d 個）", missing, total)
	}
}

func servicesWithoutLogCap(t *testing.T, raw []byte) (missing []string, total int) {
	t.Helper()
	var c struct {
		Services map[string]struct {
			Logging struct {
				Driver  string            `yaml:"driver"`
				Options map[string]string `yaml:"options"`
			} `yaml:"logging"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatalf("compose を解釈できません: %v", err)
	}
	for name, s := range c.Services {
		o := s.Logging.Options
		if s.Logging.Driver != "json-file" || o["max-size"] == "" || o["max-file"] == "" {
			missing = append(missing, name)
		}
	}
	return missing, len(c.Services)
}
