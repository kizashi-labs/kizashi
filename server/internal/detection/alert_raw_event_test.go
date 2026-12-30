package detection

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **アラートは、鳴らしたイベントを持っていること。**
//
// 実測 (2026-11-04, 検証EC2): 24 時間の [Sigma] アラート 554 件がすべて raw_event NULL、
// IOC アラート 20 件も NULL だった。api の AlertPipeline は INSERT に raw_event を
// 入れておらず、server-detect の IOC 経路も RawEvent を詰めていなかった。
// どのプロセス・どの接続が鳴らしたかをアラートから辿れず、誤検知の調べが止まった。

func TestEncodeRawEvent(t *testing.T) {
	ctx := context.Background()
	event := map[string]interface{}{"image": `C:\Windows\System32\cmd.exe`, "pid": 42}

	p := &AlertPipeline{}
	if got := p.encodeRawEvent(ctx, "t1", nil); got != nil {
		t.Errorf("イベントが無いのに raw_event を作った: %q", *got)
	}
	got := p.encodeRawEvent(ctx, "t1", event)
	if got == nil {
		t.Fatal("暗号化なしで raw_event を作らなかった（以前の NULL のまま）")
	}
	var back map[string]interface{}
	if err := json.Unmarshal([]byte(*got), &back); err != nil || back["image"] != event["image"] {
		t.Errorf("平文の raw_event が元のイベントでない: %q (%v)", *got, err)
	}

	// 暗号化の書き方を渡されたら、それを通す（暗号化した環境で平文を残さない）。
	// 鍵のテナントは「行が入ったテナント」をそのまま渡す（ctx のテナントは空の経路）。
	var seen json.RawMessage
	var seenTenant string
	p.SetRawEventEncoder(func(_ context.Context, tenantID string, raw json.RawMessage) (*string, error) {
		seen, seenTenant = raw, tenantID
		s := "enc:xyz"
		return &s, nil
	})
	if got := p.encodeRawEvent(ctx, "00000000-0000-0000-0000-000000000001", event); got == nil || *got != "enc:xyz" || len(seen) == 0 {
		t.Errorf("渡した書き方を通さなかった: got=%v seen=%q", got, seen)
	}
	if seenTenant != "00000000-0000-0000-0000-000000000001" {
		t.Errorf("行のテナントを鍵に渡していない: %q", seenTenant)
	}

	// 書けなければ NULL（アラートは残す）。平文に落とさない。
	p.SetRawEventEncoder(func(context.Context, string, json.RawMessage) (*string, error) {
		return nil, errors.New("no key")
	})
	if got := p.encodeRawEvent(ctx, "t1", event); got != nil {
		t.Errorf("暗号化に失敗したのに平文で残した: %q", *got)
	}
}

// INSERT が raw_event を書き、3 つの経路（Sigma・IOC・ユーザー定義）がイベントを渡していること。
// insertAlert は *pgxpool.Pool に直接書くので、DB 無しで確かめられる形で留める。
func TestPipelineInsertWritesRawEvent(t *testing.T) {
	src, err := os.ReadFile("alert_pipeline.go")
	if err != nil {
		t.Fatal(err)
	}
	s := srcscan.Code(src)
	// 行を入れて tenant_id を受け取り、そのテナントで書いた raw_event を同じ行に書く。
	if !regexp.MustCompile(`RETURNING id, tenant_id`).MatchString(s) {
		t.Error("INSERT が tenant_id を返していません。鍵のテナントを行と揃えられません")
	}
	if !regexp.MustCompile(`UPDATE alerts SET raw_event = \$1 WHERE id = \$2`).MatchString(s) {
		t.Fatal("raw_event を行に書く UPDATE がありません")
	}
	if !strings.Contains(s, "p.storeRawEvent(ctx, alertID, tenantID, params.RawEvent)") {
		t.Error("insertAlert が行のテナントで raw_event を書いていません")
	}
	calls := regexp.MustCompile(`(?s)p\.insertAlert\(ctx, insertAlertParams\{(.*?)\n\t\}\)`).FindAllStringSubmatch(s, -1)
	if len(calls) < 3 {
		t.Fatalf("insertAlert の呼び出しが %d 個しか見つかりません（走査が壊れています）", len(calls))
	}
	for _, c := range calls {
		if !strings.Contains(c[1], "RawEvent:") {
			src := regexp.MustCompile(`Source:\s+(\w+)`).FindStringSubmatch(c[1])
			t.Errorf("%v の経路が RawEvent を渡していません。raw_event が NULL で保存されます", src)
		}
	}
}

func TestEngineIOCAlertCarriesRawEvent(t *testing.T) {
	src, err := os.ReadFile("engine.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)iocAlert := &StoredAlert\{(.*?)\n\t\t\t\}`).FindStringSubmatch(srcscan.Code(src))
	if m == nil {
		t.Fatal("IOC アラートの組み立てが見つかりません（走査が壊れています）")
	}
	for _, f := range []string{"RawEvent:", "EventIDs:", "EventTime:"} {
		if !strings.Contains(m[1], f) {
			t.Errorf("server-detect の IOC アラートが %s を詰めていません", f)
		}
	}
	if got := iocRawEvent(map[string]interface{}{"dst_ip": "203.0.113.9"}); !strings.Contains(string(got), "203.0.113.9") {
		t.Errorf("iocRawEvent がイベントを写していない: %s", got)
	}
}
