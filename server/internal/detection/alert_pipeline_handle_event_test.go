package detection

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/google/uuid"
)

// AlertPipeline.handleEvent は server-api のリアルタイム検知の入口で、NATS の
// 1 メッセージ（ingestion の NormalizedEvent）を受けて Sigma・ユーザー定義ルールを
// 当て、アラートを書く。#647 以降、リアルタイムの Sigma アラートはほぼ全部ここを通る。
//
// 台帳 P2-1 の再測定（2026-12-07、CI の main@cff9d5e4）で、handleEvent・
// createAlertFromCustomRule は**被覆 0%**、createAlertFromSigma は 46 文中 12 だった。
// 部品（Sigma の評価器・ユーザー定義ルール・親プロセスの補完・抑制）にはそれぞれ
// 試験があるが、**封筒から行までを繋いだ試験が無かった**。
//
// 前半は DB 無しで回る。抑制ルールで「アラートを書く直前」に止め、どのルールが
// 書こうとしたかをヒット数で見る（insertAlert は pool を触る前に抑制を判定する。
// 抑制に当たらずに INSERT まで進めば nil の pool で panic するので、素通りが
// 緑に化けることはない）。後半は DB が要り、CI の Server Tests で回る。

// wireEnvelope は ingestion の marshalEventPayload が NATS に出す形を写す
// （NormalizedEvent。data は normalizeEventData の平らな形で、process は
// process_name / pid / ppid / command_line / image_path / username / action）。
func wireEnvelope(t *testing.T, agentID, eventID string, ts time.Time, data map[string]interface{}) []byte {
	t.Helper()
	env := map[string]interface{}{
		"agent_id":  agentID,
		"hostname":  "pipeline-e2e",
		"platform":  "windows",
		"type":      "process",
		"timestamp": ts.UTC().Format(time.RFC3339Nano),
		"data":      data,
	}
	if eventID != "" {
		env["event_id"] = eventID
	}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func processData(pid, ppid int, image, cmdline string) map[string]interface{} {
	name := image[strings.LastIndexAny(image, `\/`)+1:]
	return map[string]interface{}{
		"process_name": name,
		"pid":          pid,
		"ppid":         ppid,
		"command_line": cmdline,
		"image_path":   image,
		"username":     "",
		"action":       "create",
	}
}

const pipelineEncodedPSRule = `
title: Pipeline E2E Encoded PowerShell
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: 'pipeline-e2e-marker'
  condition: selection
tags:
  - attack.execution
  - attack.t1059.001
level: high
`

const pipelineOfficeChildRule = `
title: Pipeline E2E Office Spawns Shell
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\winword.exe'
    Image|endswith: '\cmd.exe'
  condition: selection
tags:
  - attack.t1204.002
level: high
`

// stopBeforeInsert は全アラートを抑制ルールで止め、ヒットしたルール ID を数える。
// 抑制ルールは「どの検知が書こうとしたか」を見分ける印として使う。
func stopBeforeInsert(t *testing.T, p *AlertPipeline, rules ...SuppressionRule) *countingHitCounter {
	t.Helper()
	hits := &countingHitCounter{}
	p.SetSuppressionMatcher(matcherWith(t, rules...), hits)
	return hits
}

func countIDs(ids []string, id string) int {
	n := 0
	for _, v := range ids {
		if v == id {
			n++
		}
	}
	return n
}

func TestHandleEventRoutesWireEnvelopeToSigma(t *testing.T) {
	p := NewAlertPipeline(nil, nil)
	if err := p.GetSigmaEvaluator().LoadRule(pipelineEncodedPSRule); err != nil {
		t.Fatal(err)
	}
	// 題名と ATT&CK 技法の両方で当てる: タグ attack.t1059.001 から技法が取れて
	// insertAlert まで届いていることも見る（抑制の照合は大小文字を区別しないので、
	// 「T1059.001」と大文字で残ることは DB 付きの TestHandleEventWritesSigmaAlertRow が見る）。
	hits := stopBeforeInsert(t, p, SuppressionRule{
		ID: "ps", Name: "e2e", RuleName: "Pipeline E2E Encoded PowerShell", MITRETechnique: "T1059.001",
	})
	agent := uuid.NewString()
	ctx := context.Background()

	benign := wireEnvelope(t, agent, uuid.NewString(), time.Now(),
		processData(4100, 4000, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe -NoProfile Get-Date"))
	p.handleEvent(ctx, "events."+agent+".process", benign)
	if len(hits.ids) != 0 {
		t.Fatalf("目印の無いコマンドラインで検知が書こうとした: %v", hits.ids)
	}

	bad := wireEnvelope(t, agent, uuid.NewString(), time.Now(),
		processData(4200, 4000, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe -enc pipeline-e2e-marker"))
	p.handleEvent(ctx, "events."+agent+".process", bad)
	if countIDs(hits.ids, "ps") != 1 {
		t.Fatalf("封筒の data（image_path / command_line）から Sigma の Image / CommandLine に届いていない: hits=%v", hits.ids)
	}
}

// 親プロセスの名前は ppid から引いて ParentImage に入れる（parentResolver）。
// handleEvent は補完の後に別名を貼り直すので、親を先に見ていれば
// ParentImage を選ぶルールが当たる。貼り直しを落とすと ParentImage が空のまま残る。
func TestHandleEventResolvesParentImageFromEarlierEvent(t *testing.T) {
	p := NewAlertPipeline(nil, nil)
	if err := p.GetSigmaEvaluator().LoadRule(pipelineOfficeChildRule); err != nil {
		t.Fatal(err)
	}
	hits := stopBeforeInsert(t, p, SuppressionRule{ID: "office", Name: "e2e", RuleName: "Pipeline E2E Office Spawns Shell"})
	agent := uuid.NewString()
	other := uuid.NewString()
	ctx := context.Background()
	word := `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`
	cmd := `C:\Windows\System32\cmd.exe`

	// 親をまだ見ていない子 → 当たらない（親の名前が分からない）。
	p.handleEvent(ctx, "events."+agent+".process", wireEnvelope(t, agent, "", time.Now(), processData(5200, 5100, cmd, "cmd.exe /c whoami")))
	if len(hits.ids) != 0 {
		t.Fatalf("親を見る前に ParentImage のルールが当たった: %v", hits.ids)
	}

	// 親（winword、pid 5100）を見てから子を流すと当たる。
	p.handleEvent(ctx, "events."+agent+".process", wireEnvelope(t, agent, "", time.Now(), processData(5100, 900, word, `"WINWORD.EXE" /n invoice.docm`)))
	p.handleEvent(ctx, "events."+agent+".process", wireEnvelope(t, agent, "", time.Now(), processData(5201, 5100, cmd, "cmd.exe /c whoami")))
	if countIDs(hits.ids, "office") != 1 {
		t.Fatalf("先に見た親（winword）が子の ParentImage に入っていない: hits=%v", hits.ids)
	}

	// 親の表は端末ごと。別の端末で同じ ppid を名乗っても、こちらの親は使わない。
	p.handleEvent(ctx, "events."+other+".process", wireEnvelope(t, other, "", time.Now(), processData(5202, 5100, cmd, "cmd.exe /c whoami")))
	if countIDs(hits.ids, "office") != 1 {
		t.Fatalf("別の端末のイベントに、この端末の親が付いた: hits=%v", hits.ids)
	}
}

func TestHandleEventRoutesToCustomRuleAtThreshold(t *testing.T) {
	p := NewAlertPipeline(nil, nil)
	// ユーザー定義ルールは端末のテナントのものだけが当たる（migration 609）。
	p.SetTenantResolver(func(context.Context, string) (string, error) { return testCustomTenant, nil })
	p.GetCustomRuleEvaluator().rules = []CustomRule{{
		ID:                uuid.NewString(),
		TenantID:          testCustomTenant,
		Name:              "Pipeline E2E certutil twice",
		EventType:         "process",
		Conditions:        []CustomRuleCondition{{Field: "command_line", Operator: "contains", Value: "certutil -urlcache"}},
		ThresholdCount:    2,
		TimeWindowSeconds: 300,
		Severity:          7,
		AlertTitle:        "certutil で 2 回取得",
	}}
	hits := stopBeforeInsert(t, p, SuppressionRule{ID: "custom", Name: "e2e", RuleName: "Pipeline E2E certutil twice"})
	agent := uuid.NewString()
	ctx := context.Background()
	ev := func() []byte {
		return wireEnvelope(t, agent, uuid.NewString(), time.Now(),
			processData(6100, 6000, `C:\Windows\System32\certutil.exe`, "certutil -urlcache -f http://x/a a"))
	}

	p.handleEvent(ctx, "events."+agent+".process", ev())
	if len(hits.ids) != 0 {
		t.Fatalf("閾値 2 のルールが 1 件目で書こうとした: %v", hits.ids)
	}
	p.handleEvent(ctx, "events."+agent+".process", ev())
	if countIDs(hits.ids, "custom") != 1 {
		t.Fatalf("閾値に達したユーザー定義ルールがアラートを書こうとしない: hits=%v", hits.ids)
	}
}

// 壊れた JSON は捨てる。panic しないこと、何も書かないこと（pool が nil なので、
// 書こうとすれば panic する）。
func TestHandleEventDropsMalformedJSON(t *testing.T) {
	p := NewAlertPipeline(nil, nil)
	if err := p.GetSigmaEvaluator().LoadRule(pipelineEncodedPSRule); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{nil, []byte("{"), []byte(`"pipeline-e2e-marker"`), []byte(`[1,2]`)} {
		p.handleEvent(context.Background(), "events.x.process", b)
	}
}

// ─── DB 付き（CI の Server Tests で回る。TEST_DATABASE_URL が無ければ skip） ───

func seedPipelineAgent(t *testing.T, ctx context.Context, agent, host string) {
	t.Helper()
	pool := customRulesPool(t)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE agent_id = $1::uuid`, agent)
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, agent)
	})
	if _, err := pool.Exec(ctx, `
		INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at)
		VALUES ($1::uuid, $2, 'windows', 'online', NOW(), NOW())`, agent, host); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
}

// 封筒 1 通から alerts の 1 行までを実 DB で通す。行には、どのルールが（rule_key）、
// どの経路で（source）、どの証拠から（event_ids = 封筒の event_id）、いつ起きた
// 事象に（event_time = 封筒の timestamp）鳴ったかと、鳴らしたイベント（raw_event）が残る。
// 5 分以内の同じイベントは 1 行に畳む。
func TestHandleEventWritesSigmaAlertRow(t *testing.T) {
	pool := customRulesPool(t)
	ctx := context.Background()
	agent := uuid.NewString()
	seedPipelineAgent(t, ctx, agent, "pipeline-e2e")

	p := NewAlertPipeline(pool, nil)
	if err := p.GetSigmaEvaluator().LoadRule(pipelineEncodedPSRule); err != nil {
		t.Fatal(err)
	}
	evidence := uuid.NewString()
	ts := time.Now().Add(-90 * time.Second).UTC().Truncate(time.Millisecond)
	data := processData(4200, 4000, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe -enc pipeline-e2e-marker")

	p.handleEvent(ctx, "events."+agent+".process", wireEnvelope(t, agent, evidence, ts, data))
	// 同じ端末・同じルールの 2 件目は 5 分の窓で畳む。
	p.handleEvent(ctx, "events."+agent+".process", wireEnvelope(t, agent, uuid.NewString(), ts, data))

	rows, err := pool.Query(ctx, `
		SELECT title, severity, source, COALESCE(mitre_technique, ''), COALESCE(rule_key, ''),
		       COALESCE(event_ids::text[], '{}'), event_time, COALESCE(raw_event::text, ''), status
		FROM alerts WHERE agent_id = $1::uuid`, agent)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
		var title, source, tech, ruleKey, raw, status string
		var sev int
		var ids []string
		var evTime *time.Time
		if err := rows.Scan(&title, &sev, &source, &tech, &ruleKey, &ids, &evTime, &raw, &status); err != nil {
			t.Fatal(err)
		}
		if title != "[Sigma] Pipeline E2E Encoded PowerShell" || source != AlertSourceSigma || status != "open" {
			t.Errorf("title=%q source=%q status=%q", title, source, status)
		}
		if sev != sigmaLevelToInt("high") {
			t.Errorf("severity=%d（level high → %d のはず）", sev, sigmaLevelToInt("high"))
		}
		if tech != "T1059.001" {
			t.Errorf("mitre_technique=%q（タグ attack.t1059.001 から T1059.001 のはず）", tech)
		}
		if ruleKey != store.AlertRuleKeyForBuiltin("Pipeline E2E Encoded PowerShell") {
			t.Errorf("rule_key=%q", ruleKey)
		}
		if len(ids) != 1 || ids[0] != evidence {
			t.Errorf("event_ids=%v（封筒の event_id %s を証拠として残すはず）", ids, evidence)
		}
		if evTime == nil || !evTime.Equal(ts) {
			t.Errorf("event_time=%v（封筒の timestamp %v のはず）", evTime, ts)
		}
		if !strings.Contains(raw, "pipeline-e2e-marker") {
			t.Errorf("raw_event に鳴らしたイベントが残っていない: %.200s", raw)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("アラートが %d 行（同じイベント 2 通は 1 行に畳むはず）", n)
	}
}

// event_id を持たない古い送り手の封筒でも、アラートは書く（event_ids は空）。
// 「不明」を失敗として扱うと、送り手を上げるまで検知が止まる。
func TestHandleEventWithoutEventIDStillWritesAlert(t *testing.T) {
	pool := customRulesPool(t)
	ctx := context.Background()
	agent := uuid.NewString()
	seedPipelineAgent(t, ctx, agent, "pipeline-e2e-old")

	p := NewAlertPipeline(pool, nil)
	if err := p.GetSigmaEvaluator().LoadRule(pipelineEncodedPSRule); err != nil {
		t.Fatal(err)
	}
	p.handleEvent(ctx, "events."+agent+".process", wireEnvelope(t, agent, "", time.Now(),
		processData(4300, 4000, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell.exe -enc pipeline-e2e-marker")))

	var nIDs int
	if err := pool.QueryRow(ctx, `
		SELECT COALESCE(cardinality(event_ids), 0) FROM alerts WHERE agent_id = $1::uuid`, agent).Scan(&nIDs); err != nil {
		t.Fatalf("event_id の無い封筒でアラートが書かれていない: %v", err)
	}
	if nIDs != 0 {
		t.Errorf("event_ids に %d 件（証拠の ID を知らないので空のはず）", nIDs)
	}
}

func TestHandleEventWritesCustomRuleAlertRow(t *testing.T) {
	pool := customRulesPool(t)
	ctx := context.Background()
	agent := uuid.NewString()
	seedPipelineAgent(t, ctx, agent, "pipeline-e2e-custom")

	p := NewAlertPipeline(pool, nil)
	// 端末のテナントは本物の引き手で agents から引く（seedPipelineAgent は列の DEFAULT で既定テナント）。
	p.SetTenantResolver(func(ctx context.Context, agentID string) (string, error) {
		return store.LookupAgentTenant(store.WithSystemAccess(ctx), pool, agentID)
	})
	ruleID := uuid.NewString()
	p.GetCustomRuleEvaluator().rules = []CustomRule{{
		ID:                ruleID,
		TenantID:          store.DefaultTenantID,
		Name:              "Pipeline E2E certutil twice",
		EventType:         "process",
		Conditions:        []CustomRuleCondition{{Field: "command_line", Operator: "contains", Value: "certutil -urlcache"}},
		ThresholdCount:    2,
		TimeWindowSeconds: 300,
		Severity:          7,
		AlertTitle:        "certutil で 2 回取得",
		AlertDescription:  "certutil でファイルを取得",
		MitreTags:         []string{"T1105"},
	}}
	evidence := uuid.NewString()
	data := processData(6100, 6000, `C:\Windows\System32\certutil.exe`, "certutil -urlcache -f http://x/a a")
	p.handleEvent(ctx, "events."+agent+".process", wireEnvelope(t, agent, uuid.NewString(), time.Now(), data))
	p.handleEvent(ctx, "events."+agent+".process", wireEnvelope(t, agent, evidence, time.Now(), data))

	var title, desc, source, tech, ruleKey string
	var sev int
	var ids []string
	if err := pool.QueryRow(ctx, `
		SELECT title, COALESCE(description, ''), severity, source, COALESCE(mitre_technique, ''),
		       COALESCE(rule_key, ''), COALESCE(event_ids::text[], '{}')
		FROM alerts WHERE agent_id = $1::uuid`, agent).Scan(&title, &desc, &sev, &source, &tech, &ruleKey, &ids); err != nil {
		t.Fatalf("閾値に達したユーザー定義ルールのアラートが 1 行になっていない: %v", err)
	}
	if title != "certutil で 2 回取得" || sev != 7 || source != AlertSourceCustomRule || tech != "T1105" {
		t.Errorf("title=%q severity=%d source=%q mitre=%q", title, sev, source, tech)
	}
	if ruleKey != store.AlertRuleKeyForCustom(ruleID) {
		t.Errorf("rule_key=%q（custom:<ルールの id> のはず）", ruleKey)
	}
	if !strings.Contains(desc, "2件/300秒") {
		t.Errorf("description=%q（閾値に達した件数と窓を書くはず）", desc)
	}
	if len(ids) != 1 || ids[0] != evidence {
		t.Errorf("event_ids=%v（閾値に届かせた 2 件目の event_id のはず）", ids)
	}
}
