package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 探索コマンドのバースト検知から、AWS SSM の常駐処理が**自分で**起動したものを外す。
//
// 2026-11-12 に検証EC2 で実測（24 時間・検証サーバ自身）:
//
//	親 /snap/amazon-ssm-agent/13349/amazon-ssm-agent  → ps        2,832 回
//	親 /snap/amazon-ssm-agent/13349/ssm-agent-worker  → hostname    576 回
//	SSM で送ったコマンド（ssm-document-worker → sh → …）→ getent 458・lscpu 98・id 46 …
//
// 常駐処理の 2 種類がどの 10 分窓にも入っているので、閾値 5 種類のうち 2 つが常に
// 埋まり、運用で 3 種類打つだけで鳴っていた（7 日で 151 件、すべて検証サーバ自身）。
//
// 試験は**出荷しているルール本文**（rulepacks/core.json）をそのまま読む。
// 本文の写しで試すと、出荷物から指定が消えても緑のまま残る。

const discoveryBurstRuleName = "探索コマンドの短時間バースト（ディスカバリ）"

func shippedDiscoveryBurstRule(t *testing.T) *DetectionRule {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "rulepacks", "core.json"))
	if err != nil {
		t.Fatalf("rulepacks/core.json を読めません: %v", err)
	}
	var pack struct {
		Rules []struct {
			Name    string `json:"name"`
			Content string `json:"content"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatalf("rulepacks/core.json を解釈できません: %v", err)
	}
	for _, r := range pack.Rules {
		if r.Name == discoveryBurstRuleName {
			return &DetectionRule{ID: "disc", Name: r.Name, Type: "behavioral", Enabled: true, Severity: 6, Content: r.Content}
		}
	}
	t.Fatalf("rulepacks/core.json に %q がありません", discoveryBurstRuleName)
	return nil
}

type discProc struct {
	name   string
	parent string // parent_image（空なら付けない）
}

// feed は 1 分おきに 1 件ずつ流し、どこかで鳴ったかを返す（窓 10 分に全部収まる）。
func feedDiscoveryProcs(t *testing.T, procs []discProc) bool {
	t.Helper()
	se := NewSequenceEngine()
	se.LoadRules([]*DetectionRule{shippedDiscoveryBurstRule(t)})
	if len(se.rules) != 1 {
		t.Fatalf("出荷しているルールを読み込めませんでした（%d 本）", len(se.rules))
	}
	base := time.Unix(1_700_000_000, 0)
	fired := false
	for i, p := range procs {
		evt := map[string]any{
			"agent_id":     "ip-10-0-0-10",
			"processName":  p.name,
			"process_name": p.name,
		}
		if p.parent != "" {
			evt["parent_image"] = p.parent
		}
		if len(se.observeAt("ip-10-0-0-10", "process", evt, base.Add(time.Duration(i)*time.Minute))) > 0 {
			fired = true
		}
	}
	return fired
}

const (
	ssmDaemon = "/snap/amazon-ssm-agent/13349/amazon-ssm-agent"
	ssmWorker = "/snap/amazon-ssm-agent/13349/ssm-agent-worker"
	shParent  = "/usr/bin/sh" // ssm-document-worker → sh → コマンド
)

func TestDiscoveryBurst_SSMDaemonOwnCommandsDoNotCount(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	// 実測した形: 常駐処理の ps・hostname ＋ 運用で送った 3 種類。
	got := feedDiscoveryProcs(t, []discProc{
		{"ps", ssmDaemon}, {"hostname", ssmWorker},
		{"id", shParent}, {"uname", shParent}, {"getent", shParent},
		{"ps", ssmDaemon}, {"hostname", ssmWorker},
	})
	if got {
		t.Fatal("SSM の常駐処理が自分で起動した ps / hostname を数えて鳴りました（運用で 3 種類打つだけで鳴る形）")
	}
}

func TestDiscoveryBurst_CommandsSentThroughSSMStillFire(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	// 攻撃者も SSM を横展開に使う。SSM で送られたコマンドの親は sh なので外れない。
	got := feedDiscoveryProcs(t, []discProc{
		{"whoami", shParent}, {"id", shParent}, {"uname", shParent},
		{"ps", shParent}, {"hostname", shParent},
	})
	if !got {
		t.Fatal("SSM で送られた 5 種類の探索コマンドで鳴りませんでした（外しすぎ）")
	}
}

func TestDiscoveryBurst_SSMNameOutsideInstallPathStillCounts(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	// 名前だけ SSM を名乗る親（決まった置き場所ではない）は外さない。
	fake := "/tmp/.x/amazon-ssm-agent"
	got := feedDiscoveryProcs(t, []discProc{
		{"whoami", fake}, {"id", fake}, {"uname", fake}, {"ps", fake}, {"hostname", fake},
	})
	if !got {
		t.Fatal("決まった置き場所でない amazon-ssm-agent の子を外しました（名前で外している）")
	}
}

func TestDiscoveryBurst_MissingParentImageStillCounts(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	// 親のパスが無い（古い agent・解決に失敗した）イベントは外さない。
	got := feedDiscoveryProcs(t, []discProc{
		{"whoami", ""}, {"id", ""}, {"uname", ""}, {"ps", ""}, {"hostname", ""},
	})
	if !got {
		t.Fatal("親のパスが無いイベントを外しました（判定できないものを安全側と読んでいる）")
	}
}

func TestExcludeParentImage_RejectsBareNames(t *testing.T) {
	got := parseExcludeParentImages("r", "amazon-ssm-agent, /usr/bin/ssm-agent-worker, C:\\Program Files\\Amazon\\SSM\\ssm-agent-worker.exe")
	if len(got) != 2 {
		t.Fatalf("名前だけの項目を受け付けた、またはフルパスを落としました: %q", got)
	}
}
