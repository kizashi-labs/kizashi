package detection

import (
	"fmt"
	"sort"
	"strings"
)

// 保存の前に「このルールは一度も鳴らない」を見つける。
//
// 評価側（ruleMatchesEvent）は、知らない種別・知らない演算子・空の条件を
// どれも「一致しない」として扱う。評価としては正しいが、作った人には
// **有効なルールとして一覧に並び、攻撃が無かった環境と区別がつかない。**
// 実際に、専用の画面が送っていた値（process_event・equals・starts_with）は
// どれも評価側に無く、作れても鳴らないルールだった（2026-12-27）。

// customRuleEventTypes は event_type に書ける値。取り込みが作りうる種別と同じ集合で、
// ingestion 側の試験（custom_rule_event_types_test.go）が突き合わせる。
var customRuleEventTypes = map[string]bool{
	"process": true, "file": true, "network": true, "network_close": true,
	"dns": true, "registry": true, "auth": true, "image_load": true, "script": true,
	"process_stats": true, "process_block": true, "memory": true,
	"credential_access": true, "host_integrity": true, "create_remote_thread": true,
	"tls_handshake": true, "ps_module": true, "pipe_created": true,
	"wmi_activity": true, "eventlog_cleared": true, "service_installed": true,
	"device_event": true, "tamper": true,
}

// CustomRuleEventTypes は event_type に書ける値を並べて返す。
func CustomRuleEventTypes() []string {
	out := make([]string, 0, len(customRuleEventTypes))
	for t := range customRuleEventTypes {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// CustomRuleNeverMatches は、そのルールが絶対に鳴らない理由を並べる。空なら鳴りうる。
//
// eventType の空は「全種別が対象」で、正しい書き方。
func CustomRuleNeverMatches(eventType string, conds []CustomRuleCondition) []string {
	var out []string
	if eventType != "" && !customRuleEventTypes[strings.ToLower(eventType)] {
		out = append(out, fmt.Sprintf("イベント種別 %q はありません", eventType))
	}
	if len(conds) == 0 {
		out = append(out, "条件が 1 つもありません")
	}
	for i, c := range conds {
		if strings.TrimSpace(c.Field) == "" {
			out = append(out, fmt.Sprintf("%d 番目の条件に項目名がありません", i+1))
		}
	}
	return append(out, inertReasons(conds)...)
}
