package ingestion

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBuildEventsInsert_MultiRow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	chunk := []preppedEvent{
		{evtType: "process", evtTime: now, raw: []byte(`{"a":1}`), eventID: "11111111-1111-1111-1111-111111111111"},
		{evtType: "network", evtTime: now, raw: []byte(`{"b":2}`), eventID: "22222222-2222-2222-2222-222222222222"},
		{evtType: "dns", evtTime: now, raw: []byte(`{"c":3}`), eventID: "33333333-3333-3333-3333-333333333333"},
	}
	query, args := buildEventsInsert("agent-1", "", chunk)

	// 5 params per row → 15 args for 3 rows.
	if len(args) != 15 {
		t.Fatalf("args: want 15, got %d", len(args))
	}
	// Placeholders must be sequential and correctly typed per row.
	for _, want := range []string{
		"($1, $2::uuid, $3, $4::jsonb, $5::uuid)",
		"($6, $7::uuid, $8, $9::jsonb, $10::uuid)",
		"($11, $12::uuid, $13, $14::jsonb, $15::uuid)",
	} {
		if !strings.Contains(query, want) {
			t.Errorf("query missing tuple %q\ngot: %s", want, query)
		}
	}
	// Tuples are comma-joined (one INSERT, not three).
	if strings.Count(query, "INSERT INTO events") != 1 {
		t.Errorf("expected a single INSERT statement, got: %s", query)
	}
	if strings.Count(query, "::jsonb") != 3 {
		t.Errorf("expected 3 jsonb casts, got: %s", query)
	}
	// agent_id is the 2nd arg of every row and identical.
	for _, i := range []int{1, 6, 11} {
		if args[i] != "agent-1" {
			t.Errorf("arg[%d]: want agent-1, got %v", i, args[i])
		}
	}
	// raw payloads preserved in order at the 4th arg of each row.
	if string(args[3].([]byte)) != `{"a":1}` || string(args[13].([]byte)) != `{"c":3}` {
		t.Errorf("raw payloads not bound in order: %v ... %v", args[3], args[13])
	}
	// The event_id must be written explicitly, not left to the column DEFAULT:
	// it is the only identifier the NATS envelope and the stored row share, so an
	// alert can be traced back to its evidence.
	if args[4] != chunk[0].eventID || args[14] != chunk[2].eventID {
		t.Errorf("event_ids not bound in order: %v ... %v", args[4], args[14])
	}
}

func TestBuildEventsInsert_SingleRow(t *testing.T) {
	query, args := buildEventsInsert("a", "", []preppedEvent{
		{evtType: "process", evtTime: time.Unix(1, 0), raw: []byte(`{}`), eventID: "44444444-4444-4444-4444-444444444444"},
	})
	if len(args) != 5 {
		t.Fatalf("args: want 5, got %d", len(args))
	}
	if !strings.HasSuffix(strings.TrimSpace(query), "($1, $2::uuid, $3, $4::jsonb, $5::uuid)") {
		t.Errorf("unexpected single-row query: %s", query)
	}
	if !strings.Contains(query, "event_id") {
		t.Errorf("event_id column missing from INSERT: %s", query)
	}
}

// The envelope must carry the same events.event_id the row was written with —
// that shared identifier is the whole point, and it is what lets a detection
// record which evidence it fired on.
func TestNormalizedEventCarriesEventID(t *testing.T) {
	ne := NormalizedEvent{
		AgentID: "a1", Type: "process",
		EventID:   "55555555-5555-5555-5555-555555555555",
		Timestamp: time.Unix(1_700_000_000, 0),
		Data:      json.RawMessage(`{}`),
	}
	b, err := json.Marshal(ne)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back map[string]interface{}
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back["event_id"] != ne.EventID {
		t.Errorf("event_id not on the wire: %v", back["event_id"])
	}
	// Producers older than this field omit it; the JSON must stay valid and the
	// consumer must see "" rather than a decode error.
	b2, _ := json.Marshal(NormalizedEvent{AgentID: "a1", Type: "process", Data: json.RawMessage(`{}`)})
	if strings.Contains(string(b2), "event_id") {
		t.Errorf("empty event_id must be omitted, got: %s", b2)
	}
}

// 端末のテナントが引けたら、**列に書く**こと。
//
// **既定値に任せると全テナントのイベントが既定テナントに入ります。**
// `events.tenant_id` の DEFAULT は `app.tenant_id` から取るが、取り込みは
// 全端末を受けるので `'system'` を名乗っており、既定式はそれを既定テナントへ
// 落とすため（migration 468）。列を省くのが安全側に見えて、実は取り違える。
func TestBuildEventsInsert_WritesTenantWhenKnown(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	chunk := []preppedEvent{
		{evtType: "process", evtTime: now, raw: []byte(`{"a":1}`), eventID: "11111111-1111-1111-1111-111111111111"},
		{evtType: "network", evtTime: now, raw: []byte(`{"b":2}`), eventID: "22222222-2222-2222-2222-222222222222"},
	}
	tenant := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	query, args := buildEventsInsert("agent-1", tenant, chunk)

	if !strings.Contains(query, "tenant_id") {
		t.Fatalf("tenant_id 列が INSERT にありません: %s", query)
	}
	// 6 params per row → 12 args for 2 rows.
	if len(args) != 12 {
		t.Fatalf("args: want 12, got %d", len(args))
	}
	for _, want := range []string{
		"($1, $2::uuid, $3, $4::jsonb, $5::uuid, $6::uuid)",
		"($7, $8::uuid, $9, $10::jsonb, $11::uuid, $12::uuid)",
	} {
		if !strings.Contains(query, want) {
			t.Errorf("query missing tuple %q\ngot: %s", want, query)
		}
	}
	// tenant は各行の 6 番目。
	for _, i := range []int{5, 11} {
		if args[i] != tenant {
			t.Errorf("arg[%d]: want %s, got %v", i, tenant, args[i])
		}
	}
	if strings.Count(query, "INSERT INTO events") != 1 {
		t.Errorf("expected a single INSERT statement, got: %s", query)
	}
}

// テナントが引けないときは **列ごと外す**こと。
//
// 空文字を `$n::uuid` に渡すと PostgreSQL は 22P02 で**バッチ丸ごと**拒みます。
// 「引けなかった 1 端末」が「その端末のイベントが 1 件も保存されない」に
// 化けるので、既定値に落とす経路を残します。
func TestBuildEventsInsert_OmitsTenantColumnWhenUnknown(t *testing.T) {
	query, args := buildEventsInsert("a", "", []preppedEvent{
		{evtType: "process", evtTime: time.Unix(1, 0), raw: []byte(`{}`), eventID: "44444444-4444-4444-4444-444444444444"},
	})
	if strings.Contains(query, "tenant_id") {
		t.Errorf("テナント不明なのに tenant_id 列を書いています: %s", query)
	}
	if len(args) != 5 {
		t.Fatalf("args: want 5, got %d", len(args))
	}
	for _, a := range args {
		if s, ok := a.(string); ok && s == "" {
			t.Error("空文字をパラメータに渡しています。**22P02 でバッチが丸ごと落ちます**")
		}
	}
}

// 単発フォールバックの綴りが、一括版と同じ列を持つこと。
//
// **一括が落ちたときだけ通る道**なので、ずれても普段は誰も気づきません。
// 実際、一括で tenant_id を書き、フォールバックで書かない状態は「たまに
// 既定テナントに入る」という再現しない不具合になります。
func TestInsertEventSQLVariantsAgreeOnColumns(t *testing.T) {
	if strings.Contains(insertEventSQL, "tenant_id") {
		t.Errorf("テナント無し版に tenant_id があります: %s", insertEventSQL)
	}
	if !strings.Contains(insertEventWithTenantSQL, "tenant_id") {
		t.Errorf("テナント有り版に tenant_id がありません: %s", insertEventWithTenantSQL)
	}
	if !strings.Contains(insertEventWithTenantSQL, "$6::uuid") {
		t.Errorf("tenant_id のプレースホルダが %s にありません", insertEventWithTenantSQL)
	}
	for _, col := range []string{"time", "agent_id", "event_type", "raw_data", "event_id"} {
		if !strings.Contains(insertEventSQL, col) || !strings.Contains(insertEventWithTenantSQL, col) {
			t.Errorf("%s 列がどちらかの綴りから落ちています", col)
		}
	}
}
