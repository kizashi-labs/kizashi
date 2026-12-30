package remediation

import "time"

// BuiltinRules returns the 4 built-in auto-remediation rules.
//
// ★**文面は、起きたことしか言わない。** 「隔離した」「封じ込めた」と言う通知や
// 警報には `requires` を付け、前段がこの実行で成功したときだけ走らせる。
// 2026-12-03 までは、抑止（ドライラン・除外・上限・スイッチ）で何も起きていなくても
// 「Ransomware auto-containment executed」の警報を書き、PID 0 のプロセス終了と
// 空のパスの検疫を送っていた（台帳 P5-48）。
//
// ★**対象は警報の元のイベントから引く**（TriggerOnAlertWithTarget・TargetFromEvent）。
// 2026-12-04 まで警報は pid もファイルのパスも運ばず、組み込みはプロセス終了も検疫も
// 行えなかった。
//
// ★**タグは警報が実際に出す語彙で書く。** Sigma は `attack.t1110`、待機系は `T1110`、
// IOC は `ioc` と種類（`hash` など）。tagMatches は大文字小文字と `attack.` を無視し、
// 技法は副技法にも当たる。以前の `ransomware`・`hash_match`・`brute_force` などは
// どの警報も出さず、rem-002〜004 は**有効でも一度も当たらなかった**（台帳 P5-48）。
// 古い語彙は、画面から同じ語のタグを付けた運用者の警報のために残す。
func BuiltinRules() []*RemediationRule {
	return []*RemediationRule{
		// 1. Critical alert → isolate endpoint
		{
			ID:      "rem-001-critical-isolate",
			Name:    "Critical Alert: Auto-Isolate Endpoint",
			Enabled: true,
			Trigger: RuleTrigger{
				EventType:   "alert",
				MinSeverity: 9,
				Tags:        []string{}, // matches any critical alert
			},
			Actions: []RemediationAction{
				{
					Type: "isolate_network",
					Params: map[string]string{
						"reason": "critical_severity_auto_isolation",
					},
				},
				{
					Type: "notify",
					Params: map[string]string{
						"message":  "Endpoint automatically isolated due to critical severity alert",
						"requires": "isolate_network",
					},
				},
			},
			Cooldown:  15 * time.Minute,
			CreatedAt: time.Now().UTC(),
		},
		// 2. Ransomware detection → isolate
		//
		// 以前は kill_process も並べていたが、渡せるのは process_name だけで pid が無く、
		// PID 0 を送っていた（端末が断る）。対象を知る手段が無いので外した。
		{
			ID:   "rem-002-ransomware-response",
			Name: "Ransomware: Isolate Endpoint",
			// ★**既定で無効**（2026-12-04、利用者の判断）。タグを T1486 に合わせると
			// 初めて当たるようになり、検証 EC2 の過去 30 日で 26 件・3 台が深刻度 8 の
			// 自動隔離の対象になる量だった。深刻度 9 以上は rem-001 が隔離するので、
			// 8 まで広げるかは運用者が画面で有効にして決める。
			Enabled: false,
			Trigger: RuleTrigger{
				EventType:   "alert",
				MinSeverity: 8,
				// T1486 = Data Encrypted for Impact
				Tags: []string{"t1486", "ransomware", "file_encryption"},
			},
			Actions: []RemediationAction{
				{
					Type: "isolate_network",
					Params: map[string]string{
						"reason": "ransomware_containment",
					},
				},
				{
					Type: "create_alert",
					Params: map[string]string{
						"title":    "Ransomware: endpoint isolated automatically",
						"requires": "isolate_network",
					},
				},
				{
					Type: "notify",
					Params: map[string]string{
						"message":  "Ransomware detected: endpoint isolated",
						"requires": "isolate_network",
					},
				},
			},
			Cooldown:  30 * time.Minute,
			CreatedAt: time.Now().UTC(),
		},
		// 3. Malware hash match → quarantine file
		//
		// 当たるのはハッシュの IOC（タグ `ioc`・`hash`）。対象のパスは当たったイベントの
		// path / image_path から引く（TargetFromEvent）。パスが無ければ送らない。
		//
		// ★**既定では無効のまま。** 検疫は端末のファイルを動かすので、IOC の
		// 誤登録 1 件で正規のファイルまで動く。
		//
		// IOC の警報は server-detect が作り、api が NATS の alerts.<ID> を購読して
		// 修復へ渡す（detection.SubscribeDetectAlertsForRemediation）。#2223 の時点では
		// この経路が無く、有効にしても動かなかった。
		{
			ID:      "rem-003-malware-quarantine",
			Name:    "Malware Hash Match: Quarantine File",
			Enabled: false,
			Trigger: RuleTrigger{
				EventType:   "alert",
				MinSeverity: 7,
				Tags:        []string{"hash", "malware", "hash_match", "ioc_match"},
			},
			Actions: []RemediationAction{
				{
					Type: "quarantine_file",
					Params: map[string]string{
						"reason": "malware_hash_match",
					},
				},
				{
					Type: "notify",
					Params: map[string]string{
						"message":  "Malicious file quarantined due to hash match",
						"requires": "quarantine_file",
					},
				},
			},
			Cooldown:  5 * time.Minute,
			CreatedAt: time.Now().UTC(),
		},
		// 4. Brute force → notify only
		//
		// ★**IP を遮断するアクションは存在しない。** 以前は名前が「Block Source IP」で、
		// 「auto-block triggered」の警報を書いていたが、何も遮断していなかった。
		// ID は画面と実行ログの互換のために残す。
		{
			ID:      "rem-004-brute-force-block",
			Name:    "Brute Force: Notify (no automatic block)",
			Enabled: true,
			Trigger: RuleTrigger{
				EventType:   "alert",
				MinSeverity: 6,
				// T1110 = Brute Force（T1110.001 など副技法にも当たる）
				Tags: []string{"t1110", "brute_force", "auth_failure", "failed_login"},
			},
			Actions: []RemediationAction{
				{
					Type: "notify",
					Params: map[string]string{
						"message": "Brute force detected. Auto-remediation does not block source IPs; block it manually if needed",
					},
				},
			},
			Cooldown:  10 * time.Minute,
			CreatedAt: time.Now().UTC(),
		},
	}
}

// LoadBuiltins loads all built-in remediation rules into the engine.
//
// **組み込みルールは表に入れない。コードが正。**
//
// 表に入れると、版を上げて組み込みの内容を直しても既存環境には反映されない
// （この repo には `rules` 表の正が `rulepacks` なのに migration で直そうとして
// 4 回失敗した前例がある）。運用者が画面から足したルールだけを表に置き、
// 起動時に組み込みと重ねる。
//
// そのぶん、**組み込みルールの有効・無効の切り替えは保存できない。**
// EnableRule がそのことを呼び出し側に返す。
func LoadBuiltins(e *Engine) {
	for _, rule := range BuiltinRules() {
		e.addInMemory(rule)
	}
}

// builtinIDs は組み込みルールの ID の集合。
//
// 表に行が無いので、切り替えを保存できるかどうかの判定に使う。
// BuiltinRules() から作るので、組み込みを足しても自動で追随する。
func builtinIDs() map[string]bool {
	ids := make(map[string]bool)
	for _, r := range BuiltinRules() {
		ids[r.ID] = true
	}
	return ids
}
