package store

import (
	"context"
	"sort"
	"strings"
	"testing"
)

// テナント列を持つのに RLS 方針が無い表を、**名前で固定します。**
//
// ## なぜ要るのか
//
// endpoint_software (463) / software_inventory_snapshots (464) /
// vulnerabilities ほか (465) は、どれも同じ壊れ方でした ——
// **表を足すときに方針を足し忘れ、それを誰も報告しなかった**。016 で
// 作られた表が 027 のマルチテナント化から漏れ、450/451 の作り込みからも
// 漏れ、400 本を超える migration を挟んで残っていました。
//
// 3 回続けて同じ形で見つかったので、4 回目を人の注意力に任せません。
//
// ## 何を数えているか
//
// `agent_id` または `tenant_id` を持つ表のうち、**RLS を有効にしていない**
// もの。列を持つのは「その行がどのテナント（どの端末）のものか決まって
// いる」ということで、方針が無ければ全テナントから読めます。
//
// ## 一覧は減る方向にしか動きません
//
// 増えたら落ちます（**新しく足した表に方針がありません**）。
// 減っても落ちます（**塞いだのに一覧から消えていません**）。
//
// ## これは「安全になった」という意味ではありません
//
// 96 表がまだ方針を持っていません。**`live_response_commands`、
// `billing_*` を含みます。**
//
// `events`（生テレメトリ）と `network_connections` は外れましたが、
// **RLS ではなくビューで絞っています**（migration 468 / 469 / 470）——
// TimescaleDB の圧縮と RLS が排他だったためで、詳しくは下の
// `viewProtectedTables` を読んでください。**機構が違うので、他の表の
// 手本にはなりません。** 手本にしてよいのは RLS を張れる普通の表で、
// そちらは migration 463 が手本です。
//
// この検査は止血であって治療ではありません。塞ぐ作業そのものは表ごとに
// 書き手と読み手の棚卸しが要ります —— 方針を入れると、テナントも名乗りも
// 持たない経路は**例外ではなく 0 行**になるからです（壊れ方が静かなので、
// 雑にやると検知が止まります）。
var tenantScopedTablesWithoutPolicy = []string{
	"agent_behavioral_baselines",
	"agent_certificates",
	"agent_config_profiles", // 508 でテナント列を足した。agentconfig.Store と配布がテナントで絞る
	"agent_enrollment_requests",
	// migration 521。テナントの持ち物ではなく、プラットフォーム運用者が発行する
	// 登録トークンの使用記録（agent_id は「どの端末の登録に使われたか」）。
	// 読み書きするのは api の署名口と /settings/enrollment-tokens（運用者のみ）で、
	// 登録した端末は既定テナントに入る（台帳 P1-13 残 3）。トークンに
	// テナントを持たせるときに、ここも列と方針を足す。
	"agent_enrollment_token_uses",
	// migration 566。テナントの持ち物ではなく、CA 署名口の判断材料（この端末の
	// 証明書の更新には、いまの鍵による所持証明が要る）。agent_id は「どの端末の
	// 印か」。読み書きするのは api の署名口だけで、edr_ingest・edr_detect には
	// 何も許していない（ingestion が乗っ取られても印を外せないことが目的）。
	// テナントの列が無いので、tenant_id を見る方針は書けない。
	"agent_renewal_proof_required",
	// migration 610（B13）。テナントの持ち物ではなく、取り込みが処理した通の ID
	// （送り直しの重なりを落とす材料）。入るのは端末の ID・乱数の ID・時刻だけで
	// テレメトリの中身は無い。読み書きするのは ingestion（edr_ingest）だけで、
	// ingestion は全テナントの端末を受けるのでテナントを名乗らない。
	"ingest_batch_ids",
	// migration 611（B11）。テナントの持ち物ではなく、端末へのコマンドの送り箱。
	// 中身は api が publish したコマンドそのもので、端末ごとに 1 台の ingestion が
	// 送る。読み書きするのは ingestion（edr_ingest）だけで、ingestion は全テナントの
	// 端末を受けるのでテナントを名乗らない（ingest_batch_ids と同じ扱い）。
	"agent_command_queue",
	// migration 495 でテナント列を持たせた（それまでは列すら無く、全テナント
	// 共有だった）。絞るのは handler（AgentHandler.ownsGroup / ListGroups・
	// AgentPolicyHandler.Assign）。RLS を張らないのは、グループのポリシーを
	// 引く読み手（AgentPolicyStore.GetForGroup など）がエージェント側の
	// 経路でテナントを名乗らず、張った瞬間に 0 行になって既定ポリシーへ
	// 黙って落ちるため。張るなら読み手の棚卸しが先。
	"agent_groups",
	"agent_policies",
	"agent_tags",
	"alert_routing_destinations",
	"alert_routing_rules",
	"alert_suppression_rules",
	"anomaly_scores",
	"api_endpoints",       // 514 でテナント列を足した。/admin/api-security の handler が tenant_id で絞る
	"api_scan_jobs",       // 同上
	"api_security_events", // 同上
	"api_vulnerabilities", // 同上
	"asset_criticality_scores",
	"asset_inventory",
	"audit_logs",          // 539 でテナント列を足した。書き込み時に入れ、読み手は store.AuditTenantCondition で列だけを見る
	"auto_response_rules", // 508 でテナント列を足した。/auto-response の handler と store が tenant_id で絞る
	"automation_triggers",
	"billing_customers",
	"billing_subscriptions",
	"chaos_approvals",
	"chaos_experiments",
	"chaos_runs",
	"cloud_identity_providers",
	"compliance_evidence",
	"compliance_evidence_items", // 496 でテナント列を足した。handler が tenant_id で絞る
	"compliance_evidence_tasks", // 同上
	"compliance_remediation_rules",
	"compliance_reports",
	"compliance_score_history", // 541 でテナント列を足した。集計がテナントごとに書き、レポートのプレビューが tenant_id で絞る
	"compliance_scores",
	"container_events",         // 579 でテナント列を足した。/containers の handler が tenant_id で絞る
	"container_images",         // 515 でテナント列を足した。/container-security の handler が tenant_id で絞る
	"container_runtime_events", // 同上
	"container_workloads",      // 同上。一意性も (tenant_id, cluster, namespace, name) に
	"correlation_groups",
	"cspm_accounts",
	"dark_web_findings", // 512 でテナント列を足した。/dark-web の handler が tenant_id で絞る
	"dark_web_keywords", // 512 でテナント列を足した。一意性もテナントの中に限る
	"data_classification_findings",
	"deception_assets", // 579 でテナント列を足した。/admin/deception の handler が tenant_id で絞る
	"deception_events", // 同上
	"deception_traps",  // 同上
	"device_events",
	"discovered_assets",
	"dlp_violations",
	"dns_alerts",
	"dns_queries",
	"drp_monitors",
	"edr_policy_assignments",
	"encryption_policies",
	"endpoint_encryption",
	"endpoint_tags",
	"fim_events",
	"fim_rules", // 507 でテナント列を足した。/fim-rules の handler と store が tenant_id で絞る
	"forensics_automation_jobs",
	"forensics_jobs",
	"governance_policies",
	"hardening_assessments",
	"honeypots",
	"incident_drills",
	"insider_threat_events",         // 531 でテナント列を足した。/insider-threat/events が tenant_id で絞る
	"insider_threat_investigations", // 531 でテナント列を足した。調査案件の一覧・作成・件数が tenant_id で絞る
	"integration_configs",           // 513 でテナント列を足した。一意性も (tenant_id, integ_type) に
	"iot_devices",                   // 579 でテナント列を足した。/wireless/iot と /iot-ot/devices が tenant_id で絞る
	"itdr_identity_risk",
	"itdr_incidents",
	"itdr_rules",
	"k8s_policy_violations", // 515 でテナント列を足した。/container-security の handler が tenant_id で絞る
	"k8s_security_policies", // 同上
	"live_response_commands",
	"live_response_sessions",
	"log_analysis_jobs",     // 529 でテナント列を足した。/admin/log-analysis の handler が tenant_id で絞る
	"log_parse_rules",       // 同上
	"maintenance_windows",   // 507 でテナント列を足した。/maintenance-windows の handler と store が tenant_id で絞る
	"mdm_apps",              // 506 でテナント列を足した。/admin/mdm/apps の handler が tenant_id で絞る
	"mdm_enrollment_tokens", // 506 でテナント列を足した。一覧と発行が tenant_id を使い、登録はトークンのテナントへ
	"mdm_profiles",          // 506 でテナント列を足した。/admin/mdm/profiles の handler が tenant_id で絞る
	"memory_artifacts",
	"metric_aggregates", // 536 でテナント列を足した。/metrics/query が tenant_id で絞る
	"metrics_definitions",
	"metrics_snapshots",
	"network_anomalies",
	"notification_history",  // 530 でテナント列を足した。/notification-history の handler と store が tenant_id で絞る
	"notification_channels", // 497 でテナント列を足した。handler と Dispatcher が tenant_id で絞る（背景の送信はテナントを名乗らない）
	"nta_baselines",
	"nta_detections",
	"nta_rules",
	"oauth2_clients",      // 502 でテナント列を足した。/admin/oauth2 の handler が tenant_id で絞る
	"oncall_integrations", // 511 でテナント列を足した。/admin/oncall と /oncall/trigger が tenant_id で絞る
	"orchestration_workflows",
	"packet_captures",
	"pentest_engagements",
	"pentest_findings",
	"phishing_campaigns",
	"phishing_recipients",
	"phishing_templates",
	"process_baselines",
	"process_block_rules", // 507 でテナント列を足した。端末への配布は端末のテナントの規則だけ
	"quarantine_actions",
	"quarantined_files",
	"remediation_actions",
	"remediation_journal",
	"remediation_logs",
	"report_schedules", // 545 でテナント列を足した。/reports/schedules が tenant_id で絞り、配信の集計はそのテナントで作る
	"report_templates", // 540 でテナント列を足した。/report-templates が tenant_id で絞る（NULL は組み込み。読めるが変えられない）
	"response_actions",
	"risk_scores",
	"risk_scoring_models",
	"sandbox_submissions",
	"scheduled_reports", // 542 でテナント列を足した。/admin/reports/schedules が tenant_id で絞り、送る報告はそのテナントで作る
	"security_assessments",
	"security_dw_datasets",
	"security_dw_queries",
	"security_metrics_history", // 537 でテナント列を足した。毎時の集計がテナントごとに書き、/admin/security-metrics が tenant_id で絞る
	"security_metrics",         // 536 でテナント列を足した。/metrics の記録と読み出しが tenant_id で絞る
	"siem_configs",             // 513 でテナント列を足した。/admin/siem/configs と siem.Connector が tenant_id で絞る
	"siem_targets",             // 500 でテナント列を足した。handler と siem.Forwarder が tenant_id で絞る（転送はテナントを名乗らない）
	"signup_registrations",
	"sla_policies", // 532 でテナント列を足した。/admin/security-sla の handler と alertSLA が tenant_id で絞る
	"soc_shifts",   // 579 でテナント列を足した。/soc/shifts の handler が tenant_id で絞る
	"soc_tickets",  // 510 でテナント列を足した。/soc/tickets の handler が tenant_id で絞る
	"supply_chain_vendors",
	"support_tickets",
	"suppression_rules",
	"tenant_audit_log",
	"tenant_encryption_keys",
	"tenant_quotas",
	"tenant_roles",
	"training_programs",
	"ueba_anomalies", // テナント列は無い。handler が端末（agents.tenant_id）の持ち主で絞る
	"user_invitations",
	"vuln_remediations",
	"webhook_configs",   // 498 でテナント列を足した。handler と EventForwarder が tenant_id で絞る（転送はテナントを名乗らない）
	"webhook_targets",   // 499 でテナント列を足した。handler と WebhookNotifier が tenant_id で絞る（転送はテナントを名乗らない）
	"wireless_networks", // 579 でテナント列を足した。/wireless の handler が tenant_id で絞る。一意性も (tenant_id, bssid) に
	"yara_scan_jobs",
	"yara_scan_results",
	"zero_trust_access_logs",
	"ztna_policies",
}

// viewProtectedTables は「RLS ではなくビューで絞っている実体表」です。
//
// ## なぜ例外が要るのか
//
// **`events` に RLS は張れません。** TimescaleDB は圧縮（columnstore）と
// 行レベルセキュリティを同時に持てず、どちらを先に有効にしても他方が
// 拒まれます（2.25.2 / pg16 で実測。migration 468 のヘッダに再現手順）。
// events は検証環境で 13 GB / 47,842,118 行なので、圧縮を捨てる方は
// ディスクの都合で採れません。
//
// 代わりに実体を `events_raw` に退け、同名のビュー `events` でテナントを
// 絞りました（migration 469）。アプリが繋ぐ `edr_app` は実体への権限を
// 持たないので、通れる道はビューだけです。
//
// ## ここに足す条件
//
// **「RLS が張れなかった」だけでは足りません。** 下の
// `TestViewProtectedTablesAreActuallyProtected` が、ビューが実在して
// テナントを見ていること、`edr_app` が実体にも chunk にも届かないことを
// 実 DB で確かめます。**書くだけでは通りません。**
var viewProtectedTables = map[string]string{
	"events_raw": "生テレメトリ。TimescaleDB の圧縮と RLS が排他なので、" +
		"ビュー `events`（migration 469）で絞る",
	// events と同じ hypertable / 同じ制約。**ただしビューの述語は素直**で、
	// `COALESCE` がありません —— 塞いだ時点で 0 行だったので、埋め戻す
	// 対象も NULL を吸収する橋渡しも要りませんでした（migration 470）。
	"network_connections_raw": "ネットワークのフロー記録。events と同じく" +
		"圧縮と RLS が排他なので、ビュー `network_connections`（migration 470）で絞る",
}

// liveTenantScopedTablesWithoutPolicy は、いまの DB の姿を数えます。
func liveTenantScopedTablesWithoutPolicy(t *testing.T) []string {
	t.Helper()
	rows, err := rlsPool(t).Query(context.Background(), `
		SELECT c.relname
		  FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = 'public'
		   AND c.relkind = 'r'
		   AND NOT c.relrowsecurity
		   AND EXISTS (
		       SELECT 1 FROM information_schema.columns col
		        WHERE col.table_schema = 'public'
		          AND col.table_name = c.relname
		          AND col.column_name IN ('agent_id','tenant_id'))
		 ORDER BY 1`)
	if err != nil {
		t.Fatalf("表を数えられません: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan: %v", err)
		}
		// ビューで絞っている実体表は、方針が無いのが正しい姿。
		if _, ok := viewProtectedTables[name]; ok {
			continue
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	return out
}

// ratchetDiff は「増えた」「減った」を返します。**両方向を見ます。**
func ratchetDiff(pinned, live []string) (added, closed []string) {
	p := map[string]bool{}
	for _, n := range pinned {
		p[n] = true
	}
	l := map[string]bool{}
	for _, n := range live {
		l[n] = true
	}
	for _, n := range live {
		if !p[n] {
			added = append(added, n)
		}
	}
	for _, n := range pinned {
		if !l[n] {
			closed = append(closed, n)
		}
	}
	sort.Strings(added)
	sort.Strings(closed)
	return added, closed
}

func TestNoNewTenantScopedTableEscapesRLS(t *testing.T) {
	live := liveTenantScopedTablesWithoutPolicy(t)

	// **走査が届いているかの負の対照。** 0 件は「全部塞がった」ではなく、
	// ほぼ確実に「問い合わせが何も見ていない」です（migration 未適用の DB、
	// スキーマ違い、権限）。**ここを黙って緑にすると、この検査は二度と
	// 何も報告しません。**
	if len(live) == 0 {
		t.Fatal("テナント列を持つのに方針が無い表が 0 件でした。" +
			"**全部塞がったのではなく、走査が壊れています** —— " +
			"migration 適用済みの DB を指しているか確かめてください")
	}

	added, closed := ratchetDiff(tenantScopedTablesWithoutPolicy, live)
	for _, n := range added {
		t.Errorf("%s は agent_id / tenant_id を持ちますが RLS 方針がありません。"+
			"**このままでは全テナントから読めます。** 表を足すときは "+
			"ENABLE + FORCE ROW LEVEL SECURITY と方針も足してください"+
			"（migration 463 が手本です）。いま塞げない事情があるなら、"+
			"tenantScopedTablesWithoutPolicy に足して理由を残してください", n)
	}
	for _, n := range closed {
		t.Errorf("%s は方針を持つようになりました。"+
			"tenantScopedTablesWithoutPolicy から消してください"+
			"（**消し忘れると、次に同じ表が漏れても気づけません**）", n)
	}
	if len(added) == 0 && len(closed) == 0 {
		t.Logf("方針が無いテナント列つきの表: %d 件（一覧と一致）", len(live))
	}
}

// 通常状態では上の 2 つのループは一度も回りません。判定を直接動かします。
func TestTheTenantRatchetRuleFires(t *testing.T) {
	for _, c := range []struct {
		name          string
		pinned, live  []string
		added, closed int
	}{
		{"変化なし", []string{"a", "b"}, []string{"a", "b"}, 0, 0},
		{"増えた", []string{"a"}, []string{"a", "b"}, 1, 0},
		{"塞いだ", []string{"a", "b"}, []string{"a"}, 0, 1},
		{"入れ替わった", []string{"a"}, []string{"b"}, 1, 1},
		{"どちらも空", nil, nil, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			added, closed := ratchetDiff(c.pinned, c.live)
			if len(added) != c.added || len(closed) != c.closed {
				t.Errorf("増=%v 減=%v (want %d/%d)", added, closed, c.added, c.closed)
			}
		})
	}
	// 名前が出ること。数だけでは、どれを直せばよいのか分かりません。
	added, _ := ratchetDiff(nil, []string{"zzz_table"})
	if len(added) != 1 || !strings.Contains(added[0], "zzz_table") {
		t.Errorf("増えた表の名前が出ません: %v", added)
	}
}
