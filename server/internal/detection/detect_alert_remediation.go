package detection

import (
	"encoding/json"
	"log/slog"
	"strings"

	"github.com/nats-io/nats.go"

	"github.com/edr-platform/server/internal/remediation"
	"github.com/edr-platform/server/internal/safego"
)

// server-detect の警報を、api の修復（remediation.Engine）へ渡す（台帳 P5-48）。
//
// 修復を呼ぶのは api の AlertPipeline（Sigma の builtin・DB 規則、待機系）だけで、
// **server-detect が作る警報（IOC・相関・DB の Sigma・ML など）は修復に一度も届いて
// いなかった。** IOC の照合は server-detect にしか無いので、組み込みの rem-003（ハッシュの
// IOC で検疫）は有効にしても動かなかった（#2223 の Codex の指摘）。
//
// server-detect は警報を保存した後、NATS の `alerts.<警報ID>` に StoredAlert をそのまま
// 流している（Engine.publishAlert）。ここで購読して修復へ渡す。
//
// ★**隔離は渡さない**（利用者の判断 2026-12-04）。server-detect は規則ごとの
// auto_isolate で自分で隔離を決めている（applyRuleBasedResponse）。修復の rem-001
// （深刻度 9 以上で隔離）を当てると、規則が誤検知を避けて隔離を切った警報まで隔離に
// 行く。だから AlertTarget.IsolationElsewhere を立て、この経路では**隔離のアクション
// だけ**を外す（2026-12-14 から。それまでは隔離を含む規則を丸ごと飛ばし、通知も記録も
// 出なかった。台帳 P5-48）。検疫・プロセス終了・通知・webhook は走り、外した実行は
// remediation_logs に status=isolation_elsewhere で残る。
//
// ★購読は core NATS なので、api が落ちている間の警報は取りこぼす（修復は事後に
// 走らせても意味が薄いので、溜まりを流し直すことはしない）。
//
// ★**キューで購読する**（remediationQueue）。api を複数台にすると（Helm の既定は 2 台）、
// 素の購読は全台に同じ警報を配り、冷却の予約は各台のメモリにしか無いので、通知・
// webhook・端末への命令が台数分重なる（#2224 の Codex の指摘）。キューなら 1 台だけが受ける。
//
// ★**作られたときの 1 回だけを扱う。** server-detect は AI の分析の後にも同じ警報を
// alerts.<ID> で流し直す（runAIAnalysis。状態を false_positive などに替え、AIAnalysis を
// 付けて）。それを新しい警報として扱うと、冷却の切れた規則がもう一度走り、誤検知と
// 判定された後に端末へ命令が出うる（#2224 の Codex の指摘）。作成時の警報は状態が
// open で AIAnalysis を持たないので、それ以外は拾わない。

// detectAlert は StoredAlert の JSON（フィールド名は Go の名前のまま）のうち、修復に要るもの。
type detectAlert struct {
	ID       string
	AgentID  string
	Hostname string
	Severity int
	Status   string
	Source   string
	// AIAnalysis は中身を読まない。nil かどうかで、作成時か AI の分析後の流し直しかを見分ける。
	AIAnalysis json.RawMessage
	RuleName   string
	MITRETech  string
	MITRETags  []string
	RawEvent   json.RawMessage
}

// detectAlertForRemediation は `alerts.<ID>` のメッセージを修復の入力にする。
// server-detect の警報でなければ ok=false（`alerts.new` や `alerts.critical` など、
// 同じ接頭辞の別の話題を拾わない）。
func detectAlertForRemediation(subject string, data []byte) (a detectAlert, tags []string, target remediation.AlertTarget, ok bool) {
	if err := json.Unmarshal(data, &a); err != nil {
		// alerts.* に JSON でない物が来た。修復の入力ではないと答え、黙らずに残す。
		slog.Warn("修復: alerts.* のメッセージを読めませんでした。修復へは渡しません",
			"subject", subject, "error", err)
		return a, nil, target, false
	}
	if a.ID == "" || a.AgentID == "" || subject != "alerts."+a.ID {
		return a, nil, target, false
	}
	// api 自身が作った警報は、作ったところで既に修復へ渡している。
	if a.Source == AlertSourceStatefulStandby {
		return a, nil, target, false
	}
	// AI の分析の後の流し直し（状態が替わり AIAnalysis が付く）は、同じ警報の更新。
	if a.Status != "open" || (len(a.AIAnalysis) > 0 && string(a.AIAnalysis) != "null") {
		return a, nil, target, false
	}
	seen := map[string]bool{}
	add := func(t string) {
		t = strings.TrimSpace(t)
		if t != "" && !seen[strings.ToLower(t)] {
			seen[strings.ToLower(t)] = true
			tags = append(tags, t)
		}
	}
	add(a.MITRETech)
	for _, t := range a.MITRETags {
		add(t)
	}
	var ev map[string]interface{}
	if len(a.RawEvent) > 0 && json.Unmarshal(a.RawEvent, &ev) == nil {
		target = remediation.TargetFromEvent(ev)
		// IOC の警報は api の AlertPipeline と同じタグ（ioc と種類）を付ける。
		if a.Source == AlertSourceIOC {
			add("ioc")
			if m, ok := ev[iocMatchKey].(map[string]interface{}); ok {
				if typ, ok := m["type"].(string); ok {
					add(typ)
				}
			}
		}
	}
	target.IsolationElsewhere = true
	return a, tags, target, true
}

// remediationQueue は api の全台で共有するキューの名前。1 つの警報は 1 台だけが受ける。
const remediationQueue = "api-remediation"

// SubscribeDetectAlertsForRemediation は server-detect の警報を修復へ渡す購読を始める。
func SubscribeDetectAlertsForRemediation(nc *nats.Conn, rem *remediation.Engine) (*nats.Subscription, error) {
	if nc == nil || rem == nil {
		return nil, nil
	}
	return nc.QueueSubscribe("alerts.*", remediationQueue, safego.Callback("detection.detectAlertRemediation", func(msg *nats.Msg) {
		a, tags, target, ok := detectAlertForRemediation(msg.Subject, msg.Data)
		if !ok {
			return
		}
		safego.Go("detection.detectAlertRemediation.trigger", func() {
			logs := rem.TriggerOnAlertWithTarget(detachedSystemContext(), a.ID, a.AgentID, a.Hostname, a.Severity, tags, target)
			if len(logs) > 0 {
				slog.Info("修復: server-detect の警報で規則を実行しました",
					"alert_id", a.ID, "source", a.Source, "rules", len(logs))
			}
		})
	}))
}
