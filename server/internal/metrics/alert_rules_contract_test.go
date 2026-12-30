package metrics

import (
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// An alert rule that names a metric nobody emits is indistinguishable from a
// healthy system: it stays silent either way. Nothing turns red, no dashboard
// gaps, no error log — the alert simply never fires.
//
// Two shipped rules were in exactly that state until 2026-08-04:
//
//	CriticalAlertsUnacknowledged → edr_alerts_open_total    (no such metric)
//	AgentOffline                 → edr_agents_offline_total (no such metric)
//
// and the nearest real gauge (edr_open_alerts) was declared but never written,
// so it reported 0 forever. This is the same silent-failure shape as the T1110
// builtin that selected on an EventID our auth telemetry never carries: the rule
// existed, looked reasonable in review, and could not match anything.
//
// This test pins the alert-rule → metric-name contract. It deliberately checks
// only `edr_*` names: everything else in the rule file comes from exporters this
// repo does not own (node_exporter, postgres_exporter, the NATS monitoring
// endpoint, and Prometheus's own `up`).
//
// **"We do not own the exporter" was read as "nobody has to check it", and that
// was wrong.** We do own whether the exporter is deployed and scraped. Five
// alerts sat silent on exactly that gap until 2026-09-05: node_exporter was
// defined in deploy/docker-compose.monitoring.yml but prometheus.yml had no
// `node` job, postgres_exporter existed nowhere at all (so PostgresDown — the
// most basic "the database is down" alert — could not fire), and job `nats`
// pointed at nats:8222/metrics, which NATS answers with 404 because its
// monitoring port speaks JSON, not Prometheus. Two rules also named metrics no
// exporter emits under any configuration (`nats_consumer_num_pending`,
// `nats_slow_consumer_count`).
//
// That half — job label → scrape job, non-`edr_` metric → a deployed exporter —
// is checked by scripts/check_prometheus_rules.py (see its EXPORTERS table).
// The split is deliberate: this file owns "does our own registry emit it",
// that file owns "is anything wired up to produce it". Neither judges the
// other's half, so a fix never has to be made in two places.

var edrMetricRef = regexp.MustCompile(`edr_[a-z0-9_]+`)

// alertRulesPaths locates every rule file prometheus.yml loads.
//
// 以前は deploy/prometheus_alerts.yml だけを見ていました。実際に読み込まれる
// のは3ファイルで、rules/edr-alerts.yml の分（背景処理・スケジューラの警報を
// 含む）はこの契約の外にありました。1ファイルだけを見る検査は、そのファイル
// について正しく、残りについて何も言いません。
func alertRulesPaths(t *testing.T) []string {
	t.Helper()
	base := filepath.Join("..", "..", "..", "deploy")
	want := []string{
		// 以前は deploy/prometheus_alerts.yml にあり、
		// `/etc/prometheus/alerts.yml` として**単一ファイルで**マウント
		// されていました。Docker はファイルを inode で結びつけるので、
		// `git checkout` で置き換わるとコンテナに届かず、実測 2026-11-09 では
		// **55 日ぶんの変更が届かず critical の警報が 20 日間読み込まれて
		// いませんでした**。ディレクトリごとマウントされている rules/ へ
		// 移してあります。
		filepath.Join(base, "prometheus", "rules", "edr-infra-alerts.yml"),
		filepath.Join(base, "prometheus", "rules", "edr-alerts.yml"),
		// ★**recording rule も読みます（2026-09-15 追加）。**
		//
		// アラートが直接見ている名前だけを固定していたので、**アラートが
		// recording rule を経由すると、その先が検査から外れていました。**
		//
		//	EDRAgentsOffline → edr:agents:online_ratio → edr_agents_offline_total
		//	   （検査あり）        （edr: で始まるので素通り）    （誰も見ていない）
		//
		// 実測 (2026-09-15, 検証EC2): Go が出しているのは
		// `edr_agents_offline` で、`_total` 付きは存在しません。片方が無い
		// 足し算は結果が空になるため、この record は**一度も値を持った
		// ことがありません。** 端末が何台落ちても EDRAgentsOffline は
		// 鳴りませんでした。
		//
		// **この綴りは上のコメントに「かつて存在しなかった」と書いてある
		// ものと同じです。** 直したのはアラート側だけで、こちらに残って
		// いました。2 段目を読まない検査は、1 段目について正しく、
		// その先について何も言いません。
		filepath.Join(base, "prometheus", "rules", "edr-recording-rules.yml"),
	}
	var out, missing []string
	for _, p := range want {
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		} else {
			missing = append(missing, p)
		}
	}
	// **全部無いのと、一部だけ無いのは別の話。**
	//
	// 全部無いのは「このツリーに deploy/ が無い環境」なので飛ばす。
	// ★**一部だけ無いのは、ここの綴りが実物から外れた状態である。**
	// 以前はどちらも黙って飛ばしていたので、ファイルを改名した瞬間に
	// そのファイルのルールが契約の外に落ち、**違反が無いのと同じ形**に
	// なっていた（実測 2026-11-09: prometheus_alerts.yml を rules/ へ
	// 移したとき、この一覧だけが旧パスを指したまま残り、
	// EDRApiDown・EDRDetectionDown などが誰からも検査されなくなった。
	// 気づいたのは別の検査が落ちたからで、この関数は黙っていた）。
	if len(out) == 0 {
		t.Skip("アラートルールが見つかりません")
	}
	if len(missing) > 0 {
		t.Fatalf("ここに書いたパスが実物にありません: %v\n"+
			"改名か移動のあとで、この一覧だけが古い場所を指しています。"+
			"**飛ばすと、そのファイルのルールは誰からも検査されません**",
			missing)
	}
	return out
}

// declaredMetricNames reads the names promauto registers in this package.
//
// /metrics に出るのは「一度でも観測された」系列だけです。ラベル付きの
// CounterVec は、最初の観測まで1行も出ません — edr_alerts_total{severity}
// がそれで、起動直後は存在しないので「出していない名前」に見えます。
// 宣言を読めば、打ち間違いは拾ったまま、空の CounterVec を誤判定しません。
func declaredMetricNames(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("metrics.go")
	if err != nil {
		t.Fatalf("metrics.go を読めません: %v", err)
	}
	decl := regexp.MustCompile(`Name:\s*"(edr_[a-z0-9_]+)"`)
	names := map[string]bool{}
	for _, m := range decl.FindAllStringSubmatch(string(raw), -1) {
		names[m[1]] = true
		// ★**`_total` を足しません（2026-09-15）。**
		//
		// prometheus/client_golang は `_total` を自動付与しません
		// （それは OpenMetrics の話で、この repo の Counter は宣言名に
		// 自分で `_total` を書いています。実測: `_total` 無しの Counter
		// 宣言は 0 件）。
		//
		// 足していたせいで、**宣言されている `edr_agents_offline` から
		// 存在しない `edr_agents_offline_total` が「実在する」ことに
		// なっていました。** recording rule がその綴りを参照していて、
		// EDRAgentsOffline は端末が何台落ちても鳴らないまま、この検査を
		// 通り抜けていました。
		//
		// ヒストグラム/サマリの派生（`_bucket` / `_sum` / `_count`）は
		// 残します。宣言だけで一度も観測されていない型は
		// `exportedMetricNames` に出てこないため、ここが受け皿になります。
		for _, suf := range []string{"_bucket", "_sum", "_count"} {
			names[m[1]+suf] = true
		}
	}
	return names
}

// exportedMetricNames returns every metric name the /metrics endpoint actually
// serves. This is the authoritative set — it covers both the hand-written
// fmt.Fprintf block and everything promauto registered into the default
// registry, which is exactly what Prometheus would scrape.
func exportedMetricNames(t *testing.T) map[string]bool {
	t.Helper()
	rec := httptest.NewRecorder()
	Handler()(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("/metrics が %d を返しました", rec.Code)
	}
	names := map[string]bool{}
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// "<name>{labels} value" or "<name> value"
		name := line
		if i := strings.IndexAny(name, "{ "); i >= 0 {
			name = name[:i]
		}
		if name != "" {
			names[name] = true
			// Histograms/summaries expose <name>_bucket/_sum/_count; a rule may
			// key on either the base name or a suffixed series.
			for _, suf := range []string{"_bucket", "_sum", "_count"} {
				names[strings.TrimSuffix(name, suf)] = true
			}
		}
	}
	return names
}

// TestAlertRulesReferenceRealMetrics fails when deploy/prometheus_alerts.yml
// names an edr_* metric the server does not export.
func TestAlertRulesReferenceRealMetrics(t *testing.T) {
	exported := exportedMetricNames(t)
	for name := range declaredMetricNames(t) {
		exported[name] = true
	}

	var missing []string
	seen := map[string]bool{}
	for _, path := range alertRulesPaths(t) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("アラートルールを読めません (%s): %v", path, err)
		}
		inExprBlock = false
		missing = append(missing, missingMetrics(string(raw), exported, seen, path)...)
	}
	sort.Strings(missing)
	for _, name := range missing {
		t.Errorf("アラートルールが %s。"+
			"存在しないメトリクスを参照するルールは永久に沈黙し、正常な状態と区別できません", name)
	}
}

func missingMetrics(raw string, exported, seen map[string]bool, where string) []string {
	var missing []string

	// Only `expr:` lines reference metrics. Group names (edr_api, edr_host, …) and
	// prose in annotations are not queries, so scanning the whole file would
	// produce false failures.
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !isExprContext(trimmed) {
			continue
		}
		for _, name := range edrMetricRef.FindAllString(trimmed, -1) {
			if seen[name] || exported[name] {
				continue
			}
			seen[name] = true
			missing = append(missing, name+" ("+where+") を参照していますが、そんなメトリクスはありません")
		}
	}
	return missing
}

// exprState tracks whether the current line belongs to an `expr:` block, which
// may be a single line or a `|` literal spanning several.
var inExprBlock bool

// isExprContext reports whether a rule-file line is part of an alert expression.
// A multi-line `expr: |` block continues until the next rule key.
func isExprContext(trimmed string) bool {
	switch {
	case strings.HasPrefix(trimmed, "expr:"):
		inExprBlock = strings.HasSuffix(trimmed, "|") || strings.HasSuffix(trimmed, ">-")
		return true
	case trimmed == "":
		return false
	case strings.HasPrefix(trimmed, "- alert:"), strings.HasPrefix(trimmed, "for:"),
		strings.HasPrefix(trimmed, "labels:"), strings.HasPrefix(trimmed, "annotations:"),
		strings.HasPrefix(trimmed, "- name:"), strings.HasPrefix(trimmed, "rules:"),
		strings.HasPrefix(trimmed, "groups:"):
		inExprBlock = false
		return false
	}
	return inExprBlock
}

// 契約が全部のルールファイルに当たっていること。
//
// 以前は deploy/prometheus_alerts.yml だけを読んでいて、rules/edr-alerts.yml
// にある9本（今は12本）はこの契約の外にありました。1ファイルを落としても、
// 残りが健全なら何も落ちません — 走査の範囲が狭まったことは、違反が無いのと
// 同じ形をしています。
func TestTheContractCoversEveryRuleFile(t *testing.T) {
	paths := alertRulesPaths(t)
	var joined string
	for _, p := range paths {
		joined += p + "\n"
	}
	for _, want := range []string{"edr-infra-alerts.yml", "edr-alerts.yml"} {
		if !strings.Contains(joined, want) {
			t.Errorf("%s を読んでいません。そのファイルのルールは検査されません", want)
		}
	}

	// 各ファイルからアラートを1本ずつ、実際に読めていること。
	seen := map[string]bool{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s を読めません: %v", p, err)
		}
		for _, name := range []string{"EDRApiDown", "EDRBackgroundComponentFailing"} {
			if strings.Contains(string(raw), "alert: "+name) {
				seen[name] = true
			}
		}
	}
	for _, name := range []string{"EDRApiDown", "EDRBackgroundComponentFailing"} {
		if !seen[name] {
			t.Errorf("アラート %q がどのファイルからも見えていません", name)
		}
	}
}

// TestDetectionPipelineAlertsExist pins the specific rules added for the
// detection pipeline. The 2026-07-26 Windows measurement could not distinguish
// "server-detect produced no detections" from "there was nothing to detect",
// because every stateful detector and every DB rule lives in that one process.
// The metrics to tell them apart already existed (engine.go monitorConsumerLag +
// DetectionLastEventTimestamp) and Prometheus already scraped detection:8081 —
// only the rules that fire on them were missing.
func TestDetectionPipelineAlertsExist(t *testing.T) {
	var body string
	for _, p := range alertRulesPaths(t) {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("アラートルールを読めません (%s): %v", p, err)
		}
		body += srcscan.Code(raw)
	}
	for _, name := range []string{
		"EDRDetectionDown",
		"EDRDetectionPipelineStalled",
		"EDRDetectionConsumerLagging",
	} {
		if !strings.Contains(body, "alert: "+name) {
			t.Errorf("アラート %q がどのルールファイルにもありません。"+
				"検知経路が丸ごと落ちている状態を検出できなくなります", name)
		}
	}
}

// TestZeroIsAFaultRulesMustPinTheJob は、**「0 だったら異常」と読むルールに
// `job=` が付いていること**を固定します。
//
// `internal/metrics` の gauge は共有レジストリにあるので、このパッケージを
// 取り込む**全バイナリが全指標を公開します**。書いていないサービスでも
// 0 で出ます。したがって `metric == 0` は
//
//	「この処理が失敗している」
//	「このサービスはそもそもこの処理をしない」
//
// のどちらでも真になり、**外形が同じです。** 絞らないと後者で鳴ります。
//
// 実測 (2026-09-11, 検証EC2)。`EDRBackupNeverSucceeded` が critical で
// 恒常的に 2 件鳴っていました:
//
//	edr-api        api:8080        1789054498  → 2026-09-10 15:34:58Z（成功）
//	edr-detection  detection:8081  0           → 誤発火
//	edr-ingestion  ingestion:8082  0           → 誤発火
//
// バックアップを実行するのは api だけです。**鳴りっぱなしのアラートは、
// 鳴らないアラートと同じくらい役に立ちません** —— 本物の失敗が埋もれます。
// 沈黙する側（materialのない指標）は既に上の契約が見ていますが、
// **鳴りすぎる側は誰も見ていませんでした。**
//
// 同じファイルの `EDRDetectionConsumerLagging` には `job="edr-detection"` が
// 付いていて、コメントにこの罠の説明まであります。**罠は知られていて、
// 隣の 3 本には適用されていませんでした。** 知っているだけでは伝わらないので
// 検査にします。
//
// 対象を「0 を異常と読む式」に絞っているのは、そこが両者の区別が付かない
// 唯一の形だからです。`> 50000` のような閾値は、書いていないサービスの 0 では
// 成立しないので絞らなくても誤発火しません。
func TestZeroIsAFaultRulesMustPinTheJob(t *testing.T) {
	// `edr_foo`, `edr_foo{...}` に続く `== 0` / `< 1` / `<= 0`。
	zeroIsFault := regexp.MustCompile(`(edr_[a-z0-9_]+)(\{[^}]*\})?\s*(==\s*0|<=\s*0|<\s*1\b)`)

	for _, p := range alertRulesPaths(t) {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("アラートルールを読めません (%s): %v", p, err)
		}
		for _, m := range zeroIsFault.FindAllStringSubmatch(string(raw), -1) {
			metric, selector := m[1], m[2]
			if strings.Contains(selector, "job=") {
				continue
			}
			t.Errorf("%s: %s%s %s に job= がありません。\n"+
				"  この指標は internal/metrics を取り込む全バイナリが 0 で公開するため、\n"+
				"  絞らないと「この処理をしないサービス」が異常として鳴り続けます。\n"+
				"  書き込んでいるサービスの job を指定してください (例: {job=\"edr-api\"})。",
				filepath.Base(p), metric, selector, m[3])
		}
	}
}

// metricWriters は「その指標に値を入れているコードがあるか」を返します。
//
// 宣言だけの指標は、`/metrics` に **0 で出ます。** Prometheus から見ると
// 正常な 0 と区別が付きません。
func metricWriters(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("metrics.go")
	if err != nil {
		t.Fatalf("metrics.go を読めません: %v", err)
	}
	// 指標名 -> Go の識別子。
	decl := regexp.MustCompile(
		`(\w+)\s*=\s*promauto\.New\w+?(?:Vec)?\(\s*prometheus\.\w+Opts\{\s*Name:\s*"(edr_[a-z0-9_]+)"`)
	ident := map[string]string{}
	for _, m := range decl.FindAllStringSubmatch(string(raw), -1) {
		ident[m[2]] = m[1]
	}

	written := map[string]bool{}
	// ★**この一覧は古びます。** 最初 SetToCurrentTime を入れ忘れ、
	// `edr_detection_last_event_timestamp_seconds`（検知パイプラインの
	// dead-man's-switch）を「書き手なし」と誤判定しました。**検知が止まった
	// ことを知らせる指標を、この検査が「死んでいる」と言ったのです。**
	// なので下で「分類できない呼び出し」を赤にします。
	mutators := map[string]bool{
		"Set": true, "SetToCurrentTime": true, "Inc": true, "Add": true,
		"Dec": true, "Sub": true, "Observe": true, "WithLabelValues": true,
		"AddWithExemplar": true, "ObserveWithExemplar": true, "Reset": true,
	}
	// 読むだけの呼び出し。書き手とは数えません。
	readers := map[string]bool{
		"Write": true, "Describe": true, "Collect": true, "Desc": true,
		"MetricVec": true, "GetMetricWithLabelValues": true, "Delete": true,
		"DeleteLabelValues": true, // 系列を消すだけで値は書かない（Delete と同じ扱い）
		"String":            true,
	}
	// 呼び出しの正規表現は指標ごとに 1 回だけ作ります。以前はファイル×指標の
	// 組ごとに MustCompile していて（約 10 万回）、CI の -race で
	// internal/metrics が 148 秒かかる原因の大半でした（2026-10-14 実測）。
	calls := make(map[string]*regexp.Regexp, len(ident))
	for name, id := range ident {
		calls[name] = regexp.MustCompile(`\b` + regexp.QuoteMeta(id) + `\b\s*\.\s*([A-Z]\w*)`)
	}
	var unclassified []string
	root := filepath.Join("..", "..")
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		body := srcscan.Code(src)
		for name, id := range ident {
			// 識別子が出てこないファイルに正規表現を走らせない（結果は同じ）。
			if written[name] || !strings.Contains(body, id) {
				continue
			}
			// `Foo.Set(` / `Foo.WithLabelValues(...)...` を書き込みとみなす。
			// **metrics パッケージ自身も数えます** —— `metrics.BackgroundFailed`
			// のようなヘルパは、れっきとした書き手です。
			for _, m := range calls[name].FindAllStringSubmatch(body, -1) {
				switch {
				case mutators[m[1]]:
					written[name] = true
				case readers[m[1]]:
					// 読むだけ。何もしない。
				default:
					unclassified = append(unclassified, id+"."+m[1])
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できません: %v", err)
	}
	// ★**知らない呼び出しを黙って「書いていない」に倒しません。**
	// 倒すと、この検査は正しい指標を「死んでいる」と言い出します
	// （実際に SetToCurrentTime で 1 回やりました）。
	if len(unclassified) > 0 {
		sort.Strings(unclassified)
		t.Errorf("指標に対する未分類の呼び出しがあります: %v。"+
			"mutators か readers に足してください —— どちらか分からないまま"+
			"放置すると、この検査が誤った答えを出します", unclassified)
	}
	return written
}

// TestAlertedMetricsHaveAWriter は、**アラートが名指す指標に書き手がいること**を
// 固定します。
//
// ## 隣の検査では足りません
//
// `TestAlertRulesReferenceRealMetrics` は「その名前がレジストリに在るか」を
// 見ますが、`declaredMetricNames` を `exported` に足しているので、
// **`metrics.go` に宣言があれば通ります。** 値を誰も入れていなくても緑です。
//
// この穴には既に落ちています。ファイル冒頭の記録にあるとおり、
// `edr_open_alerts` は **宣言されていたが誰も書かず、0 を返し続けました。**
// そのとき直したのはアラート側で、**同じことがまた起きる経路は塞がれて
// いません。**
//
// ## 実測 (2026-09-12)
//
// `metrics.go` の 51 本のうち **17 本は、どこからも書かれていません**:
//
//	edr_alerts_total / edr_db_query_duration_seconds /
//	edr_nats_messages_processed_total / edr_auth_attempts_total /
//	edr_ioc_matches_total / edr_rule_evaluations_total /
//	edr_alert_sla_breaches_total / edr_db_pool_* / edr_ws_* /
//	edr_playbook_executions_total / edr_incidents_total ほか
//
// **いまアラートが依存しているものはありません**（走査で確認）。
// つまりこの検査は、現時点では 1 件も見つけません。**それでよいのです** ——
// 見つけるのは「この 17 本のどれかにアラートを書いた人」で、そのとき
// 隣の検査は緑を返します。
//
// 宣言だけの指標は `/metrics` に **0 で出ます。** 「まだ起きていない」と
// 「誰も数えていない」が同じ 0 になり、**アラートは永久に沈黙します。**
func TestAlertedMetricsHaveAWriter(t *testing.T) {
	written := metricWriters(t)
	if len(written) == 0 {
		t.Fatal("書き手を 1 つも見つけられていません。走査が壊れています " +
			"（この状態だと、この検査は全件を誤って赤にします）")
	}
	declared := declaredMetricNames(t)
	// 接尾辞を付けていない、metrics.go に literal で書かれた名前だけの集合。
	declaredBase := map[string]bool{}
	{
		raw, err := os.ReadFile("metrics.go")
		if err != nil {
			t.Fatalf("metrics.go を読めません: %v", err)
		}
		for _, m := range regexp.MustCompile(`Name:\s*"(edr_[a-z0-9_]+)"`).
			FindAllStringSubmatch(string(raw), -1) {
			declaredBase[m[1]] = true
		}
	}

	// ヒストグラム/サマリの派生系列は、元の名前で判定します。
	//
	// ★**`!declared[n]` で判定してはいけません（2026-09-12 に踏みました）。**
	// `declaredMetricNames` は `_bucket` / `_sum` / `_count` 付きも「宣言済み」に
	// 入れるので、`edr_http_request_duration_seconds_bucket` はその分岐に入らず、
	// **書き手のいない別の指標として扱われました。** 書き手は
	// `metrics_middleware.go:23` にあります。
	//
	// 剥がした名前が宣言されているなら、そちらで判定します。
	base := func(n string) string {
		for _, suf := range []string{"_bucket", "_sum", "_count", "_total"} {
			if !strings.HasSuffix(n, suf) {
				continue
			}
			if stripped := strings.TrimSuffix(n, suf); declaredBase[stripped] {
				return stripped
			}
		}
		return n
	}

	seen := map[string]bool{}
	for _, path := range alertRulesPaths(t) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("アラートルールを読めません (%s): %v", path, err)
		}
		inExprBlock = false
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || !isExprContext(trimmed) {
				continue
			}
			for _, name := range edrMetricRef.FindAllString(trimmed, -1) {
				b := base(name)
				if seen[b] || !declared[b] {
					continue
				}
				seen[b] = true
				if !written[b] {
					t.Errorf("アラートが %s を見ていますが、**この指標に値を入れている"+
						"コードがありません**（%s）。宣言だけの指標は /metrics に 0 で "+
						"出るので、「まだ起きていない」と「誰も数えていない」が同じ 0 に"+
						"なり、このアラートは永久に沈黙します", b, filepath.Base(path))
				}
			}
		}
	}
}
