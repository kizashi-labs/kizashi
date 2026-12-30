package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ─── 計測の仕組み自身が出したアラートを根拠にしない ──────────────────────
//
// 2026-11-13 に ENDPOINT-02（Windows の計測専用端末）で実測: 計測の起動そのものが、
// 毎回 PowerShell（T1059.001）の札が付いたアラートを出していた。
//
//	13:36:53  Change PowerShell Policies to an Insecure Level  T1059.001
//	          親 C:\Program Files\Amazon\SSM\ssm-document-worker.exe（SSM が runner を起動）
//	13:37:06  Malicious PowerShell/Script Content            T1059.001
//	13:37:06  Usage Of Web Request Commands And Cmdlets       T1059.001
//	          ScriptBlockText = "$UrlRunner = 'https://…/atomic-runner-compact.ps1…"
//
// 採点は各技法の実行開始より前のアラートを数えない。いまは T1059.001 の試験が
// 8 番目なので、これらは窓の外に落ちて数えられていない。**並びが変わって
// T1059.001 が先頭に来ると、本物の検知が無くても起動時のアラートで Technique に
// なる。** 技法の札で一致するので、窓の幅や相関の扱いでは防げない。
//
// 見分けは raw_event（アラートの元になったイベント）で行う。一覧の API は返さない
// ので、詳細（GET /api/v1/alerts/:id）を引く。**読めなかったアラートは外さない**
// —— 判定できないものを「計測の仕組みのもの」とは読まない。

// defaultHarnessScriptMarkers は計測の起動スクリプトに必ず現れる文字列。
// run-atomics / atomic-runner の名前を含む ScriptBlockText は計測の仕組みのもの。
var defaultHarnessScriptMarkers = []string{"atomic-runner", "run-atomics"}

// harnessParentSuffixes は計測の起動元（SSM のドキュメント実行）の実行ファイル。
// 試験のコマンドの親は runner の PowerShell なので、ここには当たらない。
var harnessParentSuffixes = []string{
	`\amazon\ssm\ssm-document-worker.exe`,
	`/ssm-document-worker`,
}

// harnessReason は raw_event が計測の仕組みから出たものなら理由を返す。違えば "".
func harnessReason(raw json.RawMessage, scriptMarkers []string) string {
	// 読めない raw_event（空・JSON でない・オブジェクトでない）は ev が空のまま
	// 下を素通りし、"" になる＝計測の仕組みのものとは読まない。
	var ev map[string]any
	if json.Valid(raw) {
		_ = json.Unmarshal(raw, &ev) // オブジェクトでなければ ev は空のまま
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := ev[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	parent := strings.ToLower(str("ParentImage", "parent_image"))
	for _, suf := range harnessParentSuffixes {
		if parent != "" && strings.HasSuffix(parent, suf) {
			return "SSM が計測を起動したプロセス（親 " + str("ParentImage", "parent_image") + "）"
		}
	}
	script := strings.ToLower(str("ScriptBlockText", "script_block_text"))
	for _, m := range scriptMarkers {
		if m != "" && script != "" && strings.Contains(script, strings.ToLower(m)) {
			return "計測の起動スクリプト（ScriptBlockText に " + m + "）"
		}
	}
	return ""
}

// harnessFilter は計測の仕組みのアラートを除いた一覧を返す。raw_event を持たない
// アラートは fetch で詳細を引く（fetch が nil ならそのまま残す）。
type harnessFilter struct {
	markers  []string
	excluded []string // 外したアラートの「タイトル — 理由」
	unread   int      // raw_event を読めなかった件数（外していない）
}

func (h *harnessFilter) apply(alerts []Alert, fetch func(id string) (json.RawMessage, error)) []Alert {
	kept := make([]Alert, 0, len(alerts))
	for _, a := range alerts {
		// 技法の札が無いアラートは採点に使われない（attribute が飛ばす）ので、
		// 詳細を引くまでもない。引く件数を減らす（API のレート制限、レビューの指摘）。
		if len(a.techniques()) == 0 {
			kept = append(kept, a)
			continue
		}
		raw := a.RawEvent
		if len(raw) == 0 && fetch != nil && a.ID != "" {
			got, err := fetch(a.ID)
			if err == nil {
				raw = got
			}
		}
		if len(raw) == 0 {
			h.unread++
			kept = append(kept, a)
			continue
		}
		if why := harnessReason(raw, h.markers); why != "" {
			h.excluded = append(h.excluded, fmt.Sprintf("%s — %s", a.Title, why))
			continue
		}
		kept = append(kept, a)
	}
	return kept
}

// detailInterval は詳細を引く間隔。API のレート制限は 1 IP あたり毎秒 10 件の
// 補充（router.go の APIRateLimit、burst 100）なので、それより遅く引く。
// 使い切ると、続く attribute の events の件数照会まで 429 で落ち、Telemetry が
// None に化ける（レビューの指摘）。
var detailInterval = 120 * time.Millisecond

// detailRetryWaits は 429 のときに待つ時間（3 回まで）。
var detailRetryWaits = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}

// fetchRawEvent は 1 件の詳細を引いて raw_event を返す。
func (c *client) fetchRawEvent(id string) (json.RawMessage, error) {
	if wait := detailInterval - time.Since(c.lastDetail); wait > 0 {
		time.Sleep(wait)
	}
	defer func() { c.lastDetail = time.Now() }()
	var one struct {
		RawEvent json.RawMessage `json:"raw_event"`
	}
	path := "/api/v1/alerts/" + url.PathEscape(id)
	err := c.getJSON(path, nil, &one)
	for _, w := range detailRetryWaits {
		if err == nil || !strings.HasPrefix(err.Error(), "HTTP 429") {
			break
		}
		time.Sleep(w)
		err = c.getJSON(path, nil, &one)
	}
	if err != nil {
		return nil, err
	}
	return one.RawEvent, nil
}

func splitNonEmpty(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
