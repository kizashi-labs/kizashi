package metrics

// Prometheus が叩く口と、サービスが /metrics を出している口が一致していること。
//
// **一致していなくても、何も赤くなりません。** ターゲットが down になるだけで、
// そのサービスの系列は存在せず、それを使うルールは静かに評価されません。
// アラートルール側の契約（alert_rules_contract_test.go）は「宣言した metric を
// レジストリが出すか」を見ますが、**出している口を誰も取りに来ていない**ことは
// 見ません。それはここです。
//
// 2026-09-05 の実測では、`edr-ingestion` の scrape 先が `ingestion:9091`
// —— **gRPC の口** —— を指していました。ingestion は cmd/ingestion/main.go で
// METRICS_PORT（既定 8082）に別サーバを立てており、そちらを叩くと edr_* が
// 45 系列返ります。**メトリクスは出ていて、取りに行く先が違っただけ**です。
// 稼働中の Prometheus では、このターゲットは
// `net/http: HTTP/1.x transport connection ...` で down のままでした。
//
// api は gin のルータ上で /metrics を出す（専用ポートを持たない）ので、
// ここでは見ません。取り違えが起きるのは**専用ポートを別に立てている側**です。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// metricsPortDefault は `getEnv("METRICS_PORT", "NNNN")` の既定値を読みます。
// 実際に Listen するポートはここで決まります。
var metricsPortDefault = regexp.MustCompile(`getEnv\("METRICS_PORT",\s*"(\d+)"\)`)

// scrapeTarget は prometheus.yml の job から `- targets: ['host:port']` を読みます。
func scrapeTarget(t *testing.T, promYAML, job string) (host, port string) {
	t.Helper()
	// job_name の行以降、次の job_name までの範囲で最初の targets を拾います。
	re := regexp.MustCompile(`(?s)job_name:\s*'` + regexp.QuoteMeta(job) + `'.*?targets:\s*\['([^:']+):(\d+)'\]`)
	m := re.FindStringSubmatch(promYAML)
	if m == nil {
		t.Fatalf("prometheus.yml に job %q の targets が見つかりません", job)
	}
	return m[1], m[2]
}

func TestPrometheusScrapesThePortEachServiceServesMetricsOn(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	promBytes, err := os.ReadFile(filepath.Join(root, "deploy", "prometheus", "config", "prometheus.yml"))
	if err != nil {
		t.Fatalf("deploy/prometheus/config/prometheus.yml を読めません: %v", err)
	}
	prom := string(promBytes)

	cases := []struct {
		job     string
		mainGo  string
		service string // compose のサービス名 = DNS 名
	}{
		{"edr-detection", filepath.Join("cmd", "detection", "main.go"), "detection"},
		{"edr-ingestion", filepath.Join("cmd", "ingestion", "main.go"), "ingestion"},
	}

	for _, tc := range cases {
		t.Run(tc.job, func(t *testing.T) {
			src, err := os.ReadFile(filepath.Join(root, "server", tc.mainGo))
			if err != nil {
				t.Fatalf("%s を読めません: %v", tc.mainGo, err)
			}
			m := metricsPortDefault.FindSubmatch(src)
			if m == nil {
				t.Fatalf(`%s に getEnv("METRICS_PORT", "…") がありません。`+
					`メトリクスサーバの立て方が変わったなら、この契約も見直してください`,
					tc.mainGo)
			}
			servesOn := string(m[1])

			host, scrapesOn := scrapeTarget(t, prom, tc.job)
			if host != tc.service {
				t.Errorf("job %s の宛先ホストが %q です（compose のサービス名は %q）",
					tc.job, host, tc.service)
			}
			if scrapesOn != servesOn {
				t.Errorf("job %s: Prometheus は :%s を叩きますが、%s は :%s で "+
					"/metrics を出しています。**ターゲットは down のままで、"+
					"このサービスの系列は 1 つも存在しません**",
					tc.job, scrapesOn, tc.service, servesOn)
			}
		})
	}
}

// scrapeTarget 自身が何も見つけられずに通ってしまわないこと。
// 一覧が空でも通る検査は、木がきれいなあいだ本物と見分けが付きません。
func TestTheScrapeConfigIsActuallyRead(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	promBytes, err := os.ReadFile(filepath.Join(root, "deploy", "prometheus", "config", "prometheus.yml"))
	if err != nil {
		t.Fatalf("deploy/prometheus/config/prometheus.yml を読めません: %v", err)
	}
	prom := srcscan.Code(promBytes)
	for _, job := range []string{"edr-api", "edr-detection", "edr-ingestion", "nats", "node", "postgres"} {
		if !strings.Contains(prom, "job_name: '"+job+"'") {
			t.Errorf("job %q が prometheus.yml にありません", job)
		}
	}
	if host, port := scrapeTarget(t, prom, "edr-api"); host != "api" || port == "" {
		t.Errorf("edr-api の宛先が読めていません: %q:%q", host, port)
	}
}
