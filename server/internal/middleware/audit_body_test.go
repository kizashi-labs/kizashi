package middleware

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/secretfield"
)

// 実測 (2026-12-02、検証 EC2) で平文の秘密が入っていた 3 つの経路の本文を、
// そのままの形で通す。**作り物の本文で測ると、本物に無い項目名で緑になる。**
//
// 値は本物ではないが、**項目名と入れ子の形は実測の `field_names` から写した**。
const (
	// /api/v1/settings ×4（enrollment_token が 36 文字で入っていた）
	realSettingsBody = `{"ai_analysis_enabled":"true","auto_response_enabled":"false",` +
		`"auto_response_pinned_off_by_deployment":"false","baseline_auto_alert":"true",` +
		`"baseline_confidence_threshold":"0.85","baseline_deviation_sensitivity":"medium",` +
		`"baseline_learning_period_days":"30","claude_api_key":"","claude_model":"ollama:llama3.1:70b",` +
		`"data_retention_days":"90","enrollment_token":"11111111-2222-3333-4444-555555555555",` +
		`"enrollment_token_legacy_until":"2026-10-28T03:00:00Z","report_schedule":"0 9 * * 1",` +
		`"server_grpc_url":""}`

	// /api/v1/users ×1（password が 19 文字で入っていた）
	realUsersBody = `{"email":"a@example.com","full_name":"Example","password":"not-a-real-secret-1","role":"analyst"}`

	// /api/v1/admin/notifications/:id ×8（smtp_password が config の中）
	realNotificationBody = `{"name":"TEST-Mail","type":"email","enabled":true,` +
		`"config":{"smtp_host":"smtp.example.com","smtp_port":"587","smtp_username":"u",` +
		`"smtp_password":"not-a-real-pw","from_address":"a@example.com","to_address":"b@example.com"}}`
)

// wholeBody は、最後まで読めた本文。
func wholeBody(b []byte) auditBody {
	return auditBody{head: b, declared: int64(len(b))}
}

// 本物の秘密の値が、どの経路の本文からも監査ログに残らないこと。
func TestTheMeasuredSecretValuesNeverReachTheAuditLog(t *testing.T) {
	cases := []struct {
		name, path, body, mustNotContain string
	}{
		{"settings の登録トークン", "/api/v1/settings", realSettingsBody, "11111111-2222-3333-4444-555555555555"},
		{"利用者のパスワード", "/api/v1/users", realUsersBody, "not-a-real-secret-1"},
		{"通知の smtp_password（入れ子）", "/api/v1/admin/notifications/abc", realNotificationBody, "not-a-real-pw"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := redactAuditBody(c.path, wholeBody([]byte(c.body)))
			if strings.Contains(got, c.mustNotContain) {
				t.Errorf("秘密の値が監査ログの本文に残っています\n経路: %s\n残った値: %q\n本文: %s",
					c.path, c.mustNotContain, got)
			}
		})
	}
}

// ★旧実装（経路名だけで判定し、素の文字列として切る）でこの検査が落ちることを
// 確かめるための対照。**落ちない検査は何も守っていない。**
func TestTheOldPathOnlyRuleWouldHaveLeakedEveryOneOfThem(t *testing.T) {
	// 旧実装そのもの。
	oldImpl := func(path, body string) string {
		if sensitiveAuditPath(path) {
			return "[redacted]"
		}
		if len(body) > 500 {
			return body[:500] + "..."
		}
		return body
	}
	cases := []struct{ path, body, secret string }{
		{"/api/v1/users", realUsersBody, "not-a-real-secret-1"},
		{"/api/v1/admin/notifications/abc", realNotificationBody, "not-a-real-pw"},
	}
	for _, c := range cases {
		if !strings.Contains(oldImpl(c.path, c.body), c.secret) {
			t.Errorf("旧実装がこの秘密を漏らさないなら、対照になっていません: %s", c.path)
		}
		if strings.Contains(redactAuditBody(c.path, wholeBody([]byte(c.body))), c.secret) {
			t.Errorf("新実装が漏らしています: %s", c.path)
		}
	}
	// settings は 503 バイトで切られていたので、トークンが切り口の
	// どちら側に来るかで漏れる・漏れないが変わる。**だから「旧実装でも
	// 漏れていなかった」とは言わない。** 実測では 36 文字がそのまま入っていた。
}

// 値に引用符が入っていても、値の全部が伏せられること。
//
// ★**ここが Go 側と migration 側の差である。** migration は正規表現なので、
// 値の部分を `[^"]+` と書くと**エスケープされた引用符の手前で止まり**、
// 後半が残ったうえ JSON まで壊す（Codex の指摘。`(?:[^"\\]|\\.)+` で直した）。
// Go 側は `json.Unmarshal` で構造として読んでから値を差し替えるので、
// エスケープの規則は encoding/json が面倒を見る。**同じ材料で両方を測る。**
func TestASecretContainingAQuoteIsFullyMasked(t *testing.T) {
	// 値は prefix"still-secret（JSON では \" とエスケープされる）
	body := `{"password":"prefix\"still-secret","name":"x"}`

	got := redactAuditBody("/api/v1/x", wholeBody([]byte(body)))
	if strings.Contains(got, "still-secret") {
		t.Errorf("引用符の後ろが残っています: %s", got)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatalf("JSON が壊れています: %v\n本文: %s", err, got)
	}
	if m["password"] != "__set__" {
		t.Errorf("値が伏せ字になっていません: %v", m["password"])
	}
	if m["name"] != "x" {
		t.Errorf("隣の項目を壊しています: %v", m["name"])
	}

	// 入れ子でも同じ（smtp_password は config の中）。
	nested := redactAuditBody("/api/v1/x", wholeBody([]byte(`{"config":{"smtp_password":"pw\"q"},"name":"x"}`)))
	if strings.Contains(nested, `pw\"q`) || strings.Contains(nested, "q\"") {
		t.Errorf("入れ子の値が残っています: %s", nested)
	}
	var n map[string]any
	if err := json.Unmarshal([]byte(nested), &n); err != nil {
		t.Fatalf("入れ子で JSON が壊れています: %v\n本文: %s", err, nested)
	}
}

// 項目名は残ること。これが監査の中身であり、P5-46 の実機確認はこれを読んで成立した。
func TestTheFieldNamesSurviveSoTheAuditStillSaysWhatWasSent(t *testing.T) {
	got := redactAuditBody("/api/v1/settings", wholeBody([]byte(realSettingsBody)))

	for _, want := range []string{
		"auto_response_enabled", "data_retention_days", "report_schedule",
		"enrollment_token", "claude_api_key",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("項目名 %q が残っていません。これを失うと「どの鍵を送ったか」が読めません\n本文: %s", want, got)
		}
	}
}

// 残した本文は JSON として読めること（`(request_body)::jsonb` が落ちない）。
func TestWhatWeStoreIsStillValidJSON(t *testing.T) {
	for _, body := range []string{realSettingsBody, realUsersBody, realNotificationBody} {
		got := redactAuditBody("/api/v1/x", wholeBody([]byte(body)))
		var v any
		if err := json.Unmarshal([]byte(got), &v); err != nil {
			t.Errorf("保存する本文が JSON として壊れています: %v\n本文: %s", err, got)
		}
	}
}

// ★旧実装は 503 バイトで JSON を壊していた（実測 8 行）。対照を置く。
func TestTheOldTruncationBrokeTheJSON(t *testing.T) {
	old := realSettingsBody[:500] + "..."
	var v any
	if err := json.Unmarshal([]byte(old), &v); err == nil {
		t.Fatal("旧実装の切り方で JSON が読めてしまうなら、対照になっていません" +
			"（実測では /api/v1/settings の 4 行が 503 バイトで壊れていた）")
	}
	if len(realSettingsBody) <= 500 {
		t.Fatalf("この本文は 500 バイトを超えていないので、切り方の対照になりません（%d バイト）",
			len(realSettingsBody))
	}
}

// 上限を超えたら項目名の一覧に落ち、それも JSON であること。
func TestOverTheLimitFallsBackToFieldNamesAndStaysJSON(t *testing.T) {
	long := map[string]string{}
	for _, k := range []string{"a", "b", "c", "d", "e", "f"} {
		long[k] = strings.Repeat("x", 120) // 合計で上限を超える
	}
	raw, err := json.Marshal(long)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= auditBodyLimit {
		t.Fatalf("材料が上限を超えていません（%d バイト）。この検査は何も測っていません", len(raw))
	}

	got := redactAuditBody("/api/v1/x", wholeBody(raw))
	if len(got) > auditBodyLimit {
		t.Errorf("上限を超えたまま保存しています（%d バイト）: %s", len(got), got)
	}
	var sum auditFieldSummary
	if err := json.Unmarshal([]byte(got), &sum); err != nil {
		t.Fatalf("落とした先が JSON として読めません: %v\n本文: %s", err, got)
	}
	if !sum.Truncated {
		t.Error("_truncated が立っていません。読む人が「全部ある」と誤読します")
	}
	if len(sum.Fields) != len(long) {
		t.Errorf("項目名が %d 件しかありません（送られたのは %d 件）", len(sum.Fields), len(long))
	}
}

// 空の秘密に伏せ字を置かないこと。置くと「入っている」という嘘になる。
//
// 実測の `claude_api_key` は空（`settings` 表の長さ 0）だった。
func TestAnEmptySecretIsNotMaskedBecauseThatWouldClaimItIsSet(t *testing.T) {
	got := redactAuditBody("/api/v1/settings", wholeBody([]byte(`{"claude_api_key":"","enrollment_token":"real-ish"}`)))

	var m map[string]any
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatal(err)
	}
	if m["claude_api_key"] != "" {
		t.Errorf("空の秘密に %q が置かれています。これは「設定済み」という嘘です", m["claude_api_key"])
	}
	if m["enrollment_token"] != "__set__" {
		t.Errorf("入っている秘密が伏せられていません: %v", m["enrollment_token"])
	}
}

// 経路での判定は残っていること（/auth/ は本文が資格情報そのもの）。
func TestThePathRuleStillDropsTheAuthBodies(t *testing.T) {
	for _, p := range []string{"/api/v1/auth/login", "/api/v1/users/me/password"} {
		if got := redactAuditBody(p, wholeBody([]byte(`{"username":"a","x":"b"}`))); got != "[redacted]" {
			t.Errorf("経路 %s の本文が残っています: %s", p, got)
		}
	}
}

// 一覧が 1 つであること。綴りの一覧が 2 つあると片方に足し忘れて片方だけ漏れる。
func TestTheSecretNameListLivesInOnePlace(t *testing.T) {
	// middleware は secretfield を通して聞く。独自の綴り一覧を持っていたら、
	// この検査が意味を持たなくなる。
	for _, k := range []string{"password", "smtp_password", "api_key", "routing_key", "webhook_url", "url"} {
		if !secretfield.Name(k) {
			t.Errorf("%q が秘密として扱われていません", k)
		}
	}
	for _, k := range []string{"server_url", "client_url", "email", "role", "claude_model"} {
		if secretfield.Name(k) {
			t.Errorf("%q を秘密として伏せています。運用者が何を設定したか分からなくなります", k)
		}
	}
}
