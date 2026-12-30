package envcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// helm の probe とコンテナポートが、その実体が実際に開く口を向いていること。
//
// **実測 (2026-10-15)**: `deploy/helm/kizashi` の detection は
// `containerPort: grpc 9092` ひとつだけを宣言し、liveness も readiness も
// `tcpSocket: port: grpc` を叩いていた。ところが `cmd/detection` が開けるのは
// `getEnv("METRICS_PORT", "8081")` の HTTP だけで、**gRPC サーバは持たない**
// （`grpc.NewServer` が 0 件）。誰も開けていない口を叩くので、k8s では
// readiness が永久に失敗して Ready にならず、liveness も落ちて
// CrashLoopBackOff になる。chart が一度も描画できていなかった
// （#1506）ので、誰も気づけなかった。
//
// ここでは「values.yaml が宣言するポート番号が、その cmd の既定ポートと
// 一致すること」だけを見る。probe の宛先そのものは helm を描画しないと
// 分からないので、描画は scripts/helm_charts_render.sh に任せる。
func TestHelmPortsMatchWhatTheBinaryListensOn(t *testing.T) {
	root := filepath.Join("..", "..", "..")

	// cmd ごとの、ソースに書かれた既定ポート。
	//   service 名 → (環境変数名, values.yaml の鍵)
	want := map[string]struct{ env, key string }{
		"api":       {"API_PORT", "http"},
		"ingestion": {"METRICS_PORT", "metrics"},
		"detection": {"METRICS_PORT", "metrics"},
	}

	values, err := os.ReadFile(filepath.Join(root, "deploy", "helm", "kizashi", "values.yaml"))
	if err != nil {
		t.Fatalf("values.yaml: %v", err)
	}

	var checked int
	for svc, w := range want {
		cmdName := svc
		src, err := os.ReadFile(filepath.Join(root, "server", "cmd", cmdName, "main.go"))
		if err != nil {
			t.Fatalf("cmd/%s/main.go: %v", cmdName, err)
		}
		port := defaultPortOf(string(src), w.env)
		if port == "" {
			t.Fatalf("cmd/%s が getEnv(%q, ...) を持っていない。"+
				"**実体が動いたのに、この検査だけが古い前提のままになる。**"+
				"どの口を開くか読み直して、この表を直すこと", cmdName, w.env)
		}
		got := valuesPortOf(string(values), svc, w.key)
		if got == "" {
			t.Errorf("values.yaml の %s.ports.%s が無い。"+
				"cmd/%s は %s=%s で待ち受ける", svc, w.key, cmdName, w.env, port)
			continue
		}
		checked++
		if got != port {
			t.Errorf("values.yaml の %s.ports.%s が %s だが、cmd/%s は %s で待ち受ける。"+
				"**誰も開けていない口を probe が叩くと、Ready にならず "+
				"CrashLoopBackOff になる。**", svc, w.key, got, cmdName, port)
		}
	}
	if checked < len(want) {
		t.Fatalf("突き合わせられたのが %d 件しかない（%d 件あるはず）。"+
			"走査が壊れていると、ずれていても「一致」に見える", checked, len(want))
	}
}

// defaultPortOf returns the fallback in getEnv("<env>", "<port>").
func defaultPortOf(src, env string) string {
	re := regexp.MustCompile(`getEnv\("` + regexp.QuoteMeta(env) + `",\s*"(\d+)"\)`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		return ""
	}
	return m[1]
}

// valuesPortOf reads `<svc>:` → `ports:` → `<key>: <n>` from values.yaml.
// 正規表現で 1 行ずつ追うのは、字下げだけが頼りの素朴な形だから。
// 読み落としたら "" を返し、呼び手が落とす。
func valuesPortOf(values, svc, key string) string {
	var inSvc, inPorts bool
	for _, ln := range strings.Split(values, "\n") {
		switch {
		case strings.HasPrefix(ln, svc+":"):
			inSvc, inPorts = true, false
		case len(ln) > 0 && ln[0] != ' ' && ln[0] != '#':
			inSvc, inPorts = false, false
		case inSvc && strings.TrimSpace(ln) == "ports:":
			inPorts = true
		case inSvc && inPorts:
			t := strings.TrimSpace(ln)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if !strings.HasPrefix(ln, "    ") {
				inPorts = false
				continue
			}
			if v, ok := strings.CutPrefix(t, key+": "); ok {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

var _ = fmt.Sprintf

// Prometheus の収集先が、その実体の既定ポートと一致していること。
//
// **Prometheus は設定ファイルの中で環境変数を展開しない。** だから
// `deploy/prometheus/config/prometheus.yml` の `targets` は固定値で、合わせる側が無い。
// 実測 (2026-10-19): `.env.example` は `METRICS_PORT=` を「設定できる」と
// 案内し、compose は detection にだけ渡していた。設定すると detection は
// 別の口で待ち、**収集だけが止まる**（`up{job="edr-detection"}==0` で
// 気づけるが、変えて得るものが無い）。変数を落として 8081 に固定した。
//
// 同じ番号を固定で持つ利用者は、測った時点で 4 つあった:
// prometheus.yml / compose の healthcheck / UPDATER_HEALTH_URLS /
// helm の values。**増えるたびにずれる余地が増えるので、ここで留める。**
func TestPrometheusTargetsMatchWhatTheBinaryListensOn(t *testing.T) {
	root := filepath.Join("..", "..", "..")

	cfg, err := os.ReadFile(filepath.Join(root, "deploy", "prometheus", "config", "prometheus.yml"))
	if err != nil {
		t.Fatalf("prometheus.yml: %v", err)
	}

	// job 名 → (cmd 名, 環境変数名)
	want := map[string]struct{ cmd, env string }{
		"edr-api":       {"api", "API_PORT"},
		"edr-detection": {"detection", "METRICS_PORT"},
		"edr-ingestion": {"ingestion", "METRICS_PORT"},
	}

	var checked int
	for job, w := range want {
		target := promTargetOf(string(cfg), job)
		if target == "" {
			t.Errorf("prometheus.yml に job %q の targets が見つからない。"+
				"**収集されていない口は、空の系列と見分けがつかない。**", job)
			continue
		}
		src, err := os.ReadFile(filepath.Join(root, "server", "cmd", w.cmd, "main.go"))
		if err != nil {
			t.Fatalf("cmd/%s/main.go: %v", w.cmd, err)
		}
		port := defaultPortOf(string(src), w.env)
		if port == "" {
			t.Fatalf("cmd/%s が getEnv(%q, ...) を持っていない。"+
				"実体が動いたのに、この検査だけが古い前提のままになる", w.cmd, w.env)
		}
		checked++
		if target != port {
			t.Errorf("prometheus.yml の %s は :%s を収集しているが、cmd/%s は :%s で待ち受ける。"+
				"**Prometheus は設定の中で環境変数を展開しないので、"+
				"合わせる側はこちらしかない。**", job, target, w.cmd, port)
		}
	}
	if checked < len(want) {
		t.Fatalf("突き合わせられたのが %d 件しかない（%d 件あるはず）。"+
			"走査が壊れていると、ずれていても「一致」に見える", checked, len(want))
	}
}

// promTargetOf returns the port in `- targets: ['<host>:<port>']` for a job.
func promTargetOf(cfg, job string) string {
	var inJob bool
	for _, ln := range strings.Split(cfg, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "- job_name:") {
			inJob = strings.Contains(t, "'"+job+"'") || strings.Contains(t, `"`+job+`"`)
			continue
		}
		if !inJob || !strings.HasPrefix(t, "- targets:") {
			continue
		}
		m := regexp.MustCompile(`:(\d+)'`).FindStringSubmatch(t)
		if m != nil {
			return m[1]
		}
	}
	return ""
}
