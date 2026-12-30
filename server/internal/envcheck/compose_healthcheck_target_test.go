package envcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/edr-platform/server/internal/srcscan"
)

// compose の healthcheck が、実体の待ち受ける口を向いていること。
//
// 実測 (2026-12-28): デモの frontend と detection は動いているのに unhealthy だった。
// frontend は 0.0.0.0（IPv4）でしか待ち受けないのに localhost（::1 が先）を、
// detection は誰も開けていない 9090 を見ていた。本番用の compose も同じだった。
// ルートの docker-compose.yml は正しく、公開版では中身が替わるのでここでは見ない。
func TestComposeHealthchecksHitWhatTheServiceListensOn(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	src, err := srcscan.ReadCode(filepath.Join(root, "server", "cmd", "detection", "main.go"))
	if err != nil {
		t.Fatalf("cmd/detection/main.go: %v", err)
	}
	port := defaultPortOf(src, "METRICS_PORT")
	if port == "" {
		t.Fatal("cmd/detection の METRICS_PORT の既定値を読めません")
	}
	for _, f := range []string{"deploy/docker-compose.demo.yml", "deploy/docker-compose.prod.yml"} {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, p := range badHealthchecks(t, raw, port) {
			t.Errorf("%s: %s", f, p)
		}
	}
}

func TestHealthcheckTargetRuleFires(t *testing.T) {
	const good = `
services:
  frontend: {healthcheck: {test: ["CMD-SHELL", "wget -q http://127.0.0.1:3000/ || exit 1"]}}
  detection: {healthcheck: {test: ["CMD-SHELL", "wget -q http://localhost:8081/readyz || exit 1"]}}
`
	if bad := badHealthchecks(t, []byte(good), "8081"); len(bad) != 0 {
		t.Errorf("正しい形で落ちます: %v", bad)
	}
	for name, y := range map[string]string{
		"frontend が localhost": strings.Replace(good, "127.0.0.1", "localhost", 1),
		"detection の口が違う":      strings.Replace(good, "8081", "9090", 1),
		"DB と NATS を見ない":       strings.Replace(good, "readyz", "healthz", 1),
		"サービスが無い":              strings.Replace(good, "  detection:", "  engine:", 1),
	} {
		if len(badHealthchecks(t, []byte(y), "8081")) == 0 {
			t.Errorf("%s: 検査が当たりません", name)
		}
	}
}

func badHealthchecks(t *testing.T, raw []byte, detectionPort string) (bad []string) {
	t.Helper()
	var c struct {
		Services map[string]struct {
			Healthcheck struct {
				Test []string `yaml:"test"`
			} `yaml:"healthcheck"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatalf("compose を解釈できません: %v", err)
	}
	for _, name := range []string{"frontend", "detection"} {
		if _, ok := c.Services[name]; !ok {
			bad = append(bad, name+" がありません（この検査の表を直してください）")
		}
	}
	front := strings.Join(c.Services["frontend"].Healthcheck.Test, " ")
	if strings.Contains(front, "localhost") {
		bad = append(bad, "frontend の healthcheck が localhost を見ています（127.0.0.1 にしてください）")
	}
	det := strings.Join(c.Services["detection"].Healthcheck.Test, " ")
	if !strings.Contains(det, ":"+detectionPort+"/readyz") {
		bad = append(bad, "detection の healthcheck が :"+detectionPort+"/readyz を見ていません: "+det)
	}
	return bad
}
