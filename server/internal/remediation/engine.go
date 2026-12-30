// Package remediation provides an auto-remediation engine that executes
// configurable actions in response to security alerts and incidents.
package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/isolation"
	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/safego"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
)

// RuleTrigger defines what events activate a RemediationRule.
type RuleTrigger struct {
	EventType   string            `json:"event_type"` // alert, incident
	MinSeverity int               `json:"min_severity"`
	Tags        []string          `json:"tags"`       // match any tag
	Conditions  map[string]string `json:"conditions"` // field:value pairs
}

// RemediationAction is a single remediation step to execute.
// Supported types: isolate_network, un_isolate_network, kill_process,
// quarantine_file, create_alert, notify, webhook.
type RemediationAction struct {
	Type   string            `json:"type"`
	Params map[string]string `json:"params"`
	Delay  time.Duration     `json:"delay"`
}

// RemediationRule defines trigger conditions and the actions to take.
type RemediationRule struct {
	ID       string              `json:"id"`
	Name     string              `json:"name"`
	Enabled  bool                `json:"enabled"`
	Trigger  RuleTrigger         `json:"trigger"`
	Actions  []RemediationAction `json:"actions"`
	Cooldown time.Duration       `json:"cooldown"`
	// RollbackTimeout, when >0 and the rule contains isolate_network, schedules
	// automatic un-isolation after this duration unless an analyst approves first.
	RollbackTimeout time.Duration `json:"rollback_timeout,omitempty"`
	CreatedAt       time.Time     `json:"created_at"`
}

// ActionResult records the outcome of a single action execution.
type ActionResult struct {
	ActionType string        `json:"action_type"`
	Success    bool          `json:"success"`
	Message    string        `json:"message"`
	Duration   time.Duration `json:"duration_ms"`
	// Suppressed は、Gatekeeper が安全弁（除外・ドライラン・上限・スイッチ）で
	// 止めたこと。失敗（送れなかった・壊れている）とは別物として数える。
	Suppressed bool `json:"suppressed,omitempty"`
	// Skipped は、`requires` の前段が成功しなかったので走らせなかったこと。
	Skipped bool `json:"skipped,omitempty"`
	// IsolationElsewhere は、隔離（または解除）をこの経路では送らなかったこと。
	// 警報を作った側（server-detect の規則の auto_isolate）が隔離を決めるので、
	// 修復は隔離のアクションだけを外し、同じ規則の他のアクションは走らせる（台帳 P5-48）。
	// Skipped と一緒に立つ。
	IsolationElsewhere bool `json:"isolation_elsewhere,omitempty"`
}

// ExecutionLog records a full rule execution event.
type ExecutionLog struct {
	ID               string         `json:"id"`
	RuleID           string         `json:"rule_id"`
	RuleName         string         `json:"rule_name"`
	TriggerID        string         `json:"trigger_id"` // alert/incident ID
	AgentID          string         `json:"agent_id"`
	Actions          []ActionResult `json:"actions"`
	Status           string         `json:"status"` // success, partial, failed
	ExecutedAt       time.Time      `json:"executed_at"`
	RollbackAt       *time.Time     `json:"rollback_at,omitempty"`
	RollbackApproved bool           `json:"rollback_approved"`
	RollbackDone     bool           `json:"rollback_done"`
}

// RemediationExclusion prevents auto-remediation on matching hosts.
type RemediationExclusion struct {
	ID              string    `json:"id"`
	HostnamePattern string    `json:"hostname_pattern"` // glob pattern, e.g. "dc-*", "prod-db-*"
	Reason          string    `json:"reason"`
	CreatedAt       time.Time `json:"created_at"`
	CreatedBy       string    `json:"created_by,omitempty"`
}

// rollbackEntry tracks a pending automatic rollback for an isolated agent.
type rollbackEntry struct {
	cancel      context.CancelFunc
	executionID string
	agentID     string
	scheduledAt time.Time
}

// Engine is the auto-remediation engine.
type Engine struct {
	pool       *pgxpool.Pool
	natsConn   *nats.Conn
	rules      []*RemediationRule
	logs       []ExecutionLog
	exclusions []RemediationExclusion
	// exclusionsUnreadable records that a load was attempted and failed.
	//
	// The list names the hosts that must never be auto-remediated, and this
	// engine isolates hosts from the network. An empty list and an unread list
	// are the same value and opposite meanings: "nothing is excluded" versus
	// "we could not find out what is excluded". Treating the second as the
	// first is how a domain controller gets isolated by a rule the operator
	// had explicitly told not to touch it.
	//
	// Deliberately NOT "no load has happened yet". An engine with no database,
	// or one whose exclusions were added in memory, has a list that is
	// perfectly well known — gating on "loaded" instead would silently disable
	// auto-remediation for every construction path that does not call the
	// loader, which is a second silent failure rather than a fix for the first.
	exclusionsUnreadable bool
	// lastExec tracks last execution time per (rule, agent) to enforce cooldown.
	// Keyed per-agent — NOT per-rule-globally — so cooldown only throttles repeated
	// action on the SAME host. A rule-global cooldown would let the first isolated
	// host suppress isolation of every OTHER host for the cooldown window, which is
	// exactly wrong for a spreading attack (each host must be acted on).
	lastExec         map[string]time.Time
	pendingRollbacks sync.Map // key: executionID → *rollbackEntry
	mu               sync.RWMutex

	// isolator is the only way this engine may take an endpoint off the network.
	// nil なら隔離アクションは実行されない（黙って成功にはしない）。
	isolator Isolator

	// observe は観察モードの規則 ID（REMEDIATION_OBSERVE_RULES）。SetObserveRules を参照。
	// 規則のスライスとは別に持つのは、LoadRulesFromDB や addInMemory が規則を
	// 差し替えても観察の指定が外れないようにするため。
	observe map[string]bool

	// notifier は notify アクションの送り先（画面の「通知チャンネル」と同じ Dispatcher）。
	// 無ければ以前どおり NATS の remediation.notifications へ出すが、**この repo に
	// その購読者は居ない**ので、届くのは notifier を繋いだときだけである（台帳 P5-48）。
	notifier Notifier
}

// Isolator is the subset of isolation.Gatekeeper this engine needs.
//
// インターフェースで受けるのは、隔離を伴わないテストで Gatekeeper 一式を
// 組み立てずに済ませるため。実体は常に *isolation.Gatekeeper。
type Isolator interface {
	Isolate(ctx context.Context, req isolation.Request) (isolation.Result, error)
	Unisolate(ctx context.Context, req isolation.Request) (isolation.Result, error)
}

// NewEngine creates a new remediation Engine.
func NewEngine(pool *pgxpool.Pool, natsConn *nats.Conn) *Engine {
	return &Engine{
		pool:     pool,
		natsConn: natsConn,
		lastExec: make(map[string]time.Time),
	}
}

// SetIsolator wires the isolation gatekeeper. 呼ばないと隔離アクションは動かない。
func (e *Engine) SetIsolator(i Isolator) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.isolator = i
}

// ObservedStatus は観察モードで当たった実行の status。
//
// 成功でも抑止でも失敗でもない。**何も試していない**ので、画面の成功率の分母にも入れない。
const ObservedStatus = "observed"

// observePrefix は観察モードで送らなかったアクションのメッセージの頭。
const observePrefix = "observe only: not sent"

// IsolationElsewhereStatus は、隔離を含む規則が server-detect の警報に当たり、隔離だけを
// 外して走った実行の status（台帳 P5-48）。外した後に残ったアクションがすべて成功したか、
// `requires` で見送られただけ（壊れたものが無い）のときに付く。残りに失敗や抑止があれば
// そちら（failed・partial・suppressed）を付ける —— 壊れた実行を隠さない。
//
// 以前は規則ごと飛ばし、remediation_logs に行が出ず、Prometheus の
// edr_remediation_triggers_total{outcome="isolation_elsewhere"} にしか残らなかった。
// 規則ごとにも警報ごとにも分からず、同じ規則の通知などの他のアクションも走らなかった。
const IsolationElsewhereStatus = "isolation_elsewhere"

// isolationElsewhereMessage は外した隔離のアクションのメッセージ。
const isolationElsewhereMessage = "skipped: isolation_elsewhere: the alert's producer (server-detect rule auto_isolate) decides isolation"

// elsewhereCooldownSuffix は、隔離を外した実行の冷却を別の鍵で刻むための印。
// 同じ鍵で刻むと、server-detect の警報で隔離を外した実行が、直後の api 自身の警報での
// 隔離（rem-001 など）を冷却で止めてしまう。NUL は規則の ID に現れない。
const elsewhereCooldownSuffix = "\x00isolation_elsewhere"

// isIsolationAction は隔離（または解除）のアクションか。
func isIsolationAction(t string) bool {
	return t == "isolate_network" || t == "un_isolate_network"
}

// SetObserveRules は、指定した規則を**観察モード**にする（台帳 P5-48）。
//
// 観察モードの規則は、有効・無効にかかわらず警報と照合し、除外・冷却も本動作と同じに
// 通したうえで、**アクションを 1 つも実行しない。** 端末へのコマンド（隔離・プロセス終了・
// 検疫）も、警報の作成も、通知も送らない。代わりに「本動作なら何を・どの端末の・どの
// ファイルに送ったか」を実行ログ（status=observed）に残す。
//
// 有効にする前に当たり方を測るためのもの。rem-003（検疫）には Gatekeeper もドライランも
// 無く、有効にすれば端末のファイルが動く。rem-002（隔離）は Gatekeeper のドライランで
// 止められるが、組み込みの切り替えは保存されず再起動で戻るので、1 週間保てない。
// 観察の指定は環境変数で渡すので、再起動をまたいで残る。
//
// **観察は有効より強い。** 観察中の規則を画面で有効にしても、観察のまま動く
// （観察をやめるのは環境変数から外したとき）。安全側に倒す。
//
// 戻り値は、いま載っているどの規則にも当たらなかった ID（綴りの誤り）。黙って
// 何も観察しない状態を作らないよう、呼び手が警告に出す。
func (e *Engine) SetObserveRules(ids []string) (unknown []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	known := make(map[string]bool, len(e.rules))
	for _, r := range e.rules {
		known[r.ID] = true
	}
	e.observe = make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		e.observe[id] = true
		if !known[id] {
			unknown = append(unknown, id)
		}
	}
	return unknown
}

// ParseObserveRules は REMEDIATION_OBSERVE_RULES（カンマ区切りの規則 ID）を分ける。
func ParseObserveRules(v string) []string {
	var out []string
	for _, id := range strings.Split(v, ",") {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// IsObserving は、その規則が観察モードかを返す。
func (e *Engine) IsObserving(ruleID string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.observe[ruleID]
}

// LoadRulesFromDB reads the remediation rules from the table.
// Call it once at start-up, before the engine starts handling alerts.
//
// ── なぜ要るか ──────────────────────────────────────────────────────
//
// 以前 AddRule / EnableRule は e.rules スライスしか触らず、NewEngine は
// ルールを 1 本も入れなかった。**運用者が登録した自動対応ルールは、再起動や
// デプロイで例外なく消え、以後は 1 本も無い状態で走り続ける。**
//
// 検知が鳴っても隔離もプロセス停止も起きない。画面にもログにも出ないので、
// **「自動対応が設定されている」という前提だけが残る。**
//
// remediation_rules 表 (migration 176) は最初からあり、列は構造体とほぼ
// 1 対 1 だった。読み書きだけが無かった。
//
// 失敗したら error を返す。**空のまま走り始めると、自動対応がゼロのことを
// 誰も知らない。** 呼び出し側が起動を止めるか、承知で進むかを選べるようにする。
func (e *Engine) LoadRulesFromDB(ctx context.Context) (int, error) {
	if e.pool == nil {
		return 0, errors.New("remediation: ルールの保存先がありません（メモリのみで動きます）")
	}
	rows, err := e.pool.Query(ctx, `
		SELECT id::text, name, COALESCE(enabled,true),
		       COALESCE(trigger_config,'{}'::jsonb), COALESCE(actions,'[]'::jsonb),
		       COALESCE(cooldown_seconds,300), COALESCE(rollback_timeout_seconds,0),
		       COALESCE(created_at, NOW())
		FROM remediation_rules ORDER BY created_at`)
	if err != nil {
		return 0, fmt.Errorf("remediation: ルールを読めません: %w", err)
	}
	defer rows.Close()

	loaded := []*RemediationRule{}
	for rows.Next() {
		r := &RemediationRule{}
		var trig, acts []byte
		var cooldownSec, rollbackSec int
		// **1 件でも読めなければ全体を失敗にする。** continue で飛ばすと
		// 自動対応ルールが 1 本だけ黙って消え、残りは読めているので件数は
		// それらしく見える。除外リスト (LoadExclusionsFromDB) と同じ判断。
		if err := rows.Scan(&r.ID, &r.Name, &r.Enabled, &trig, &acts,
			&cooldownSec, &rollbackSec, &r.CreatedAt); err != nil {
			return 0, fmt.Errorf("remediation: ルール行を読み取れませんでした: %w", err)
		}
		if err := json.Unmarshal(trig, &r.Trigger); err != nil {
			return 0, fmt.Errorf("remediation: ルール %s の trigger_config を解釈できません: %w", r.ID, err)
		}
		if err := json.Unmarshal(acts, &r.Actions); err != nil {
			return 0, fmt.Errorf("remediation: ルール %s の actions を解釈できません: %w", r.ID, err)
		}
		r.Cooldown = time.Duration(cooldownSec) * time.Second
		r.RollbackTimeout = time.Duration(rollbackSec) * time.Second
		loaded = append(loaded, r)
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("remediation: ルールの走査に失敗しました: %w", err)
	}

	// **組み込みを消さない。** e.rules を置き換えると LoadBuiltins が入れた
	// 4 本が消える。組み込みはコードが正、表は運用者が足した分、という
	// 切り分けなので、両方を重ねる。同じ ID があれば表の側を採る。
	e.mu.Lock()
	byID := make(map[string]int, len(e.rules))
	for i, r := range e.rules {
		byID[r.ID] = i
	}
	for _, r := range loaded {
		if i, ok := byID[r.ID]; ok {
			e.rules[i] = r
			continue
		}
		e.rules = append(e.rules, r)
	}
	total := len(e.rules)
	e.mu.Unlock()
	slog.Info("remediation: ルールをDBから読み込みました",
		"from_db", len(loaded), "total", total)
	return len(loaded), nil
}

// addInMemory inserts a rule without touching the table.
//
// **組み込みルール専用。** コードが正なので表には入れない。運用者が足した
// ルールは AddRule を通り、表に残る。
func (e *Engine) addInMemory(rule *RemediationRule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, r := range e.rules {
		if r.ID == rule.ID {
			e.rules[i] = rule
			return
		}
	}
	e.rules = append(e.rules, rule)
}

// ErrBuiltinNotPersisted は、組み込みルールの切り替えが再起動で戻ることを表す。
//
// **エラーだが失敗ではない。** メモリ上の切り替えは効いている。呼び出し側は
// これを見て「切り替えました。ただし再起動で戻ります」と伝える。
var ErrBuiltinNotPersisted = errors.New("組み込みルールのため、切り替えは再起動で元に戻ります")

// AddRule adds or replaces a remediation rule, in the table and in memory.
//
// **error を返すようにした。** 以前は戻り値が無く、呼び出し側は必ず成功として
// 201 を返していた。保存できなかったことが誰にも届かない。
//
// **表への書き込みが失敗したらメモリも変えない。** 片方だけ入ると、動いて
// いる間は効くのに再起動で消える —— いちばん分かりにくい形になる。
// 自動対応は隔離を含むので、「効いていたはずの期間」が後から分からなく
// なるのは避ける。
//
// 返る rule は表が採番した ID を持つ。
func (e *Engine) AddRule(ctx context.Context, rule *RemediationRule) (*RemediationRule, error) {
	if e.pool == nil {
		return nil, errors.New("remediation: ルールを保存できません（保存先がありません）")
	}
	trig, err := json.Marshal(rule.Trigger)
	if err != nil {
		return nil, err
	}
	acts, err := json.Marshal(rule.Actions)
	if err != nil {
		return nil, err
	}
	cooldownSec := int(rule.Cooldown / time.Second)
	rollbackSec := int(rule.RollbackTimeout / time.Second)

	saved := *rule
	if rule.ID == "" {
		// **ID はここで作らない。表に採番させる。** 以前ハンドラが
		// "custom-<base36>" を振っていたが、表の id は UUID なので
		// そのままでは入らない。画面には id 付きで出るのに次に開くと
		// 消える、という形だった。
		if err := e.pool.QueryRow(ctx, `
			INSERT INTO remediation_rules
			  (name, enabled, trigger_config, actions, cooldown_seconds, rollback_timeout_seconds)
			VALUES ($1,$2,$3,$4,$5,$6)
			RETURNING id::text, created_at`,
			rule.Name, rule.Enabled, trig, acts, cooldownSec, rollbackSec,
		).Scan(&saved.ID, &saved.CreatedAt); err != nil {
			return nil, fmt.Errorf("remediation: ルールを保存できません: %w", err)
		}
	} else {
		tag, err := e.pool.Exec(ctx, `
			UPDATE remediation_rules
			   SET name=$2, enabled=$3, trigger_config=$4, actions=$5,
			       cooldown_seconds=$6, rollback_timeout_seconds=$7, updated_at=NOW()
			 WHERE id=$1::uuid`,
			rule.ID, rule.Name, rule.Enabled, trig, acts, cooldownSec, rollbackSec)
		if err != nil {
			return nil, fmt.Errorf("remediation: ルールを更新できません: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return nil, fmt.Errorf("remediation: ルール %s が見つかりません", rule.ID)
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	for i, r := range e.rules {
		if r.ID == saved.ID {
			e.rules[i] = &saved
			return &saved, nil
		}
	}
	e.rules = append(e.rules, &saved)
	return &saved, nil
}

// TriggerOnAlert evaluates all enabled rules against the incoming alert and
// cooldownKey builds the per-(rule, agent) key used to throttle repeated
// remediation on the same host without suppressing action on other hosts. The
// NUL separator can't appear in a UUID rule ID or agent ID, so keys never collide.
func cooldownKey(ruleID, agentID string) string {
	return ruleID + "\x00" + agentID
}

// executes actions for rules whose trigger conditions are satisfied.
// hostname is used for exclusion list matching; pass "" if unknown.
func (e *Engine) TriggerOnAlert(
	ctx context.Context,
	alertID, agentID, hostname string,
	severity int,
	tags []string,
) []ExecutionLog {
	return e.TriggerOnAlertWithTarget(ctx, alertID, agentID, hostname, severity, tags, AlertTarget{})
}

// TriggerOnAlertWithTarget は TriggerOnAlert に、警報の元のイベントから引いた
// 対象（ファイルのパス・pid・プロセス名）を添える。kill_process と quarantine_file は
// 規則に値が書かれていなければこれを使う。以前は警報が対象を運ばなかったので、
// 組み込みの検疫（rem-003）は空のパスしか送れず、無効のままだった（台帳 P5-48）。
func (e *Engine) TriggerOnAlertWithTarget(
	ctx context.Context,
	alertID, agentID, hostname string,
	severity int,
	tags []string,
	target AlertTarget,
) []ExecutionLog {
	target.Hostname = hostname
	target.Severity = severity
	// Counted before any filtering: this is the only record that the engine was
	// reached at all. Everything downstream is observable only from inside.
	metrics.RemediationTriggers.WithLabelValues("offered").Inc()

	if e.IsExcluded(hostname) {
		metrics.RemediationTriggers.WithLabelValues("excluded_host").Inc()
		slog.Info("remediation: agent excluded from auto-remediation",
			"agent_id", agentID, "hostname", hostname)
		return nil
	}

	e.mu.Lock()
	rules := make([]*RemediationRule, len(e.rules))
	copy(rules, e.rules)
	observe := e.observe
	e.mu.Unlock()

	if len(rules) == 0 {
		metrics.RemediationTriggers.WithLabelValues("no_rules").Inc()
		return nil
	}

	var logs []ExecutionLog
	matchedAny := false
	for _, rule := range rules {
		observing := observe[rule.ID]
		if !rule.Enabled && !observing {
			continue
		}
		if !e.triggerMatches(rule.Trigger, "alert", severity, tags) {
			continue
		}
		matchedAny = true
		// ★隔離はこの警報を作った側（server-detect の規則の auto_isolate）が決める。
		// 以前はここで**規則ごと**飛ばしていたので、同じ規則の通知なども走らず、
		// remediation_logs にも行が出なかった（台帳 P5-48）。今は隔離のアクションだけを
		// 外して（executeRuleFor・observeRule）、実行を記録する。
		elsewhere := target.IsolationElsewhere && ruleIsolates(rule)
		// ★冷却は「確かめる」と「刻む」を同じ鍵の中で行う（予約）。以前は読みと書きが
		// 別の鍵で、しかも書くのは executeRule の後だったので、同じ端末で同時に鳴った
		// 2 本の警報（AlertPipeline は並行に呼ぶ）がどちらも冷却を通り、rem-001 が
		// 2 回動いていた（2026-12-03 検証 EC2 で 2 回とも実測。台帳 P5-48）。
		cdKey := cooldownKey(rule.ID, agentID)
		if elsewhere {
			cdKey = cooldownKey(rule.ID+elsewhereCooldownSuffix, agentID)
		}
		e.mu.Lock()
		last := e.lastExec[cdKey]
		if rule.Cooldown > 0 && time.Since(last) < rule.Cooldown {
			e.mu.Unlock()
			metrics.RemediationTriggers.WithLabelValues("cooldown").Inc()
			slog.Debug("remediation: rule skipped (cooldown)", "rule_id", rule.ID, "agent_id", agentID)
			continue
		}
		e.lastExec[cdKey] = time.Now()
		e.mu.Unlock()

		var log ExecutionLog
		// outcome は 1 つの実行に 1 つだけ数える（冷却で落ちた分と二重にしない）。
		switch {
		case observing:
			metrics.RemediationTriggers.WithLabelValues("observed").Inc()
			log = e.observeRule(rule, alertID, agentID, target)
		case elsewhere:
			metrics.RemediationTriggers.WithLabelValues("isolation_elsewhere").Inc()
			slog.Info("remediation: isolation removed from rule (decided by the alert's producer); other actions run",
				"rule_id", rule.ID, "agent_id", agentID, "alert_id", alertID)
			log = e.executeRuleFor(ctx, rule, alertID, agentID, target)
		default:
			metrics.RemediationTriggers.WithLabelValues("executed").Inc()
			log = e.executeRuleFor(ctx, rule, alertID, agentID, target)
		}
		logs = append(logs, log)

		e.mu.Lock()
		e.logs = append(e.logs, log)
		e.mu.Unlock()

		if e.pool != nil {
			safego.Go("remediation.Engine.persistLog", func() { e.persistLog(context.Background(), log) })
		}

		// Schedule rollback if rule has RollbackTimeout and isolation was performed
		if rule.RollbackTimeout > 0 && e.executionIsolated(log) {
			e.scheduleRollback(rule.RollbackTimeout, log.ID, agentID)
		}
	}
	if !matchedAny {
		metrics.RemediationTriggers.WithLabelValues("no_match").Inc()
	}
	return logs
}

// ApproveExecution cancels a pending automatic rollback for an execution.
// Returns true if a rollback was pending and successfully cancelled.
func (e *Engine) ApproveExecution(executionID string) bool {
	v, ok := e.pendingRollbacks.LoadAndDelete(executionID)
	if !ok {
		return false
	}
	entry := v.(*rollbackEntry)
	entry.cancel()

	// Mark as approved in in-memory log
	e.mu.Lock()
	for i, l := range e.logs {
		if l.ID == executionID {
			e.logs[i].RollbackApproved = true
			break
		}
	}
	e.mu.Unlock()

	slog.Info("remediation: rollback cancelled by analyst approval",
		"execution_id", executionID, "agent_id", entry.agentID)
	return true
}

// ListPendingRollbacks returns execution IDs with pending automatic rollbacks.
func (e *Engine) ListPendingRollbacks() []map[string]interface{} {
	var out []map[string]interface{}
	e.pendingRollbacks.Range(func(k, v interface{}) bool {
		entry := v.(*rollbackEntry)
		out = append(out, map[string]interface{}{
			"execution_id": entry.executionID,
			"agent_id":     entry.agentID,
			"scheduled_at": entry.scheduledAt,
		})
		return true
	})
	return out
}

// ─── Exclusion list ───────────────────────────────────────────────────────────

// LoadExclusionsFromDB reads all rows from remediation_exclusions and populates
// the in-memory list. Call once at startup after the DB is ready.
func (e *Engine) LoadExclusionsFromDB(ctx context.Context) error {
	if e.pool == nil {
		return nil
	}
	// この存在確認のエラーは捨てられません。捨てると exists が false のまま残り、
	// 「マイグレーション未適用」と同じ扱いで nil を返します。呼び出し側は成功と
	// 受け取り、除外リストは空のまま — 「触るな」と指定されたホストが
	// すべて自動修復の対象になります。
	var exists bool
	if err := e.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name='remediation_exclusions')`,
	).Scan(&exists); err != nil {
		e.markExclusionsUnreadable()
		return fmt.Errorf("remediation: 除外テーブルの存在確認に失敗しました: %w", err)
	}
	if !exists {
		// マイグレーション未適用は「除外が設定されていない」であって
		// 「読めなかった」ではありません。
		e.applyExclusions(nil)
		return nil
	}

	rows, err := e.pool.Query(ctx,
		`SELECT id::text, hostname_pattern, reason, created_by, created_at
		 FROM remediation_exclusions ORDER BY created_at`)
	if err != nil {
		e.markExclusionsUnreadable()
		return fmt.Errorf("remediation: failed to load exclusions: %w", err)
	}
	defer rows.Close()

	var loaded []RemediationExclusion
	for rows.Next() {
		var ex RemediationExclusion
		if err := rows.Scan(&ex.ID, &ex.HostnamePattern, &ex.Reason, &ex.CreatedBy, &ex.CreatedAt); err != nil {
			// 1行落とすと、その1台だけが黙って自動修復の対象に戻ります。
			// 部分的に読めた除外リストは、読めなかったのと同じ扱いにします。
			e.markExclusionsUnreadable()
			return fmt.Errorf("remediation: 除外行を読み取れませんでした: %w", err)
		}
		loaded = append(loaded, ex)
	}
	// 途中で失敗した反復は短いリストを残します。ここを見ないと、
	// 切り詰められた除外リストを完全なものとして採用します。
	if err := rows.Err(); err != nil {
		e.markExclusionsUnreadable()
		return fmt.Errorf("remediation: 除外リストの走査に失敗しました: %w", err)
	}

	e.applyExclusions(loaded)

	slog.Info("remediation: 除外リストをDBから読み込みました", "count", len(loaded))
	return nil
}

// AddExclusion adds a hostname exclusion pattern (in-memory + DB if available).
// addExclusionInMemory inserts an exclusion without touching the table.
//
// **テストと、表が無い環境の取り回し用。** パターン照合 (IsExcluded) を
// 確かめるのに保存は要らない。運用者の操作は AddExclusion を通り、
// 表に残る。
func (e *Engine) addExclusionInMemory(ex RemediationExclusion) {
	if ex.ID == "" {
		ex.ID = uuid.New().String()
	}
	if ex.CreatedAt.IsZero() {
		ex.CreatedAt = time.Now().UTC()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.exclusions = append(e.exclusions, ex)
}

// AddExclusion registers a hostname pattern that must never be auto-remediated.
//
// ── なぜ同期にして error を返すか ───────────────────────────────────
//
// 以前は `go func()` で書き、失敗は slog.Warn だけだった。**呼び出し側は
// 必ず 201 を返す。**
//
// 除外リストは「このホストには触るな」という指定で、このエンジンは
// **ホストをネットワークから切り離す。** 保存できていない除外は、
// 再起動した瞬間に消える —— 登録した人は登録できたと思っており、
// **次のインシデントでドメインコントローラが隔離される。**
//
// 読み込み側 (LoadExclusionsFromDB / IsExcluded) は、読めなかったときに
// 自動修復そのものを見送るところまで作り込まれている。**書き込み側だけが
// 黙っていた。**
//
// 非同期だと、保存できたかを呼び出し側が知る手段が無い。同期にして
// error を返す。
//
// **表への書き込みが失敗したらメモリにも入れない。** 片方だけ入ると、
// 動いている間は守られるのに再起動で消える —— いちばん分かりにくい形になる。
// 「守られているつもり」の期間が後から分からなくなる。
func (e *Engine) AddExclusion(ctx context.Context, ex RemediationExclusion) (RemediationExclusion, error) {
	if ex.CreatedAt.IsZero() {
		ex.CreatedAt = time.Now().UTC()
	}
	if e.pool == nil {
		return ex, errors.New("remediation: 除外を保存できません（保存先がありません）。" +
			"このホストは再起動後に自動修復の対象へ戻ります")
	}
	if ex.ID == "" {
		ex.ID = uuid.New().String()
	}
	// ON CONFLICT で既存行を更新したときは、その行の id を採る。
	// メモリとの突き合わせが id で行われるので、新しく振った id のまま
	// 入れると同じパターンが 2 つ並ぶ。
	if err := e.pool.QueryRow(ctx,
		`INSERT INTO remediation_exclusions (id, hostname_pattern, reason, created_by, created_at)
		 VALUES ($1::uuid, $2, $3, $4, $5)
		 ON CONFLICT (hostname_pattern) DO UPDATE
		   SET reason = EXCLUDED.reason, created_by = EXCLUDED.created_by
		 RETURNING id::text`,
		ex.ID, ex.HostnamePattern, ex.Reason, ex.CreatedBy, ex.CreatedAt,
	).Scan(&ex.ID); err != nil {
		return ex, fmt.Errorf("remediation: 除外を保存できません（このホストは"+
			"再起動後に自動修復の対象へ戻ります）: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	for i, cur := range e.exclusions {
		if cur.ID == ex.ID || cur.HostnamePattern == ex.HostnamePattern {
			e.exclusions[i] = ex
			return ex, nil
		}
	}
	e.exclusions = append(e.exclusions, ex)
	return ex, nil
}

// RemoveExclusion removes an exclusion by ID (in-memory + DB if available).
// Returns true if found and removed.
// RemoveExclusion deletes an exclusion by ID, from the table and from memory.
//
// **ここは AddExclusion と逆に、表から消せたらメモリからも消す。**
// 除外を外すのは「このホストも自動修復の対象に戻す」という意味なので、
// 消し損ねて守り続ける方が安全側。だから表を先に消す。
//
// 戻り値を (見つかったか, error) にした。以前は削除が失敗しても true を
// 返し、**運用者には外せたように見えて、再起動すると戻っていた。**
func (e *Engine) RemoveExclusion(ctx context.Context, id string) (bool, error) {
	if e.pool == nil {
		return false, errors.New("remediation: 除外を削除できません（保存先がありません）")
	}
	tag, err := e.pool.Exec(ctx, `DELETE FROM remediation_exclusions WHERE id = $1::uuid`, id)
	if err != nil {
		return false, fmt.Errorf("remediation: 除外を削除できません: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, ex := range e.exclusions {
		if ex.ID == id {
			e.exclusions = append(e.exclusions[:i], e.exclusions[i+1:]...)
			break
		}
	}
	return true, nil
}

// ListExclusions returns all current exclusions.
func (e *Engine) ListExclusions() []RemediationExclusion {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]RemediationExclusion, len(e.exclusions))
	copy(out, e.exclusions)
	return out
}

// IsExcluded returns true if hostname matches any exclusion pattern.
// Empty hostname never matches (pass the real hostname to benefit from exclusions).
func (e *Engine) IsExcluded(hostname string) bool {
	e.mu.RLock()
	unreadable := e.exclusionsUnreadable
	exclusions := e.exclusions
	e.mu.RUnlock()

	if unreadable {
		// 除外リストの読み込みが失敗しています。この状態で自動修復を走らせると、
		// 除外指定のあるホストにも作用します。実行しない方を選びます —
		// 実行しないのは復旧可能ですが、インシデント中に無関係なホストを
		// 隔離するのは復旧できません。
		slog.Warn("remediation: 除外リストを読めていないため自動修復を見送りました",
			"hostname", hostname)
		return true
	}
	if hostname == "" {
		return false
	}
	for _, ex := range exclusions {
		if matched, _ := filepath.Match(ex.HostnamePattern, hostname); matched {
			return true
		}
	}
	return false
}

// applyExclusions installs a list the engine actually managed to read, and with
// it the statement that the list is known. Both success paths of
// LoadExclusionsFromDB go through here — "the table is not there" is as
// definite an answer as a row set — so the flag can only be cleared by an
// answer, never by the absence of one.
func (e *Engine) applyExclusions(loaded []RemediationExclusion) {
	e.mu.Lock()
	e.exclusions = loaded
	e.exclusionsUnreadable = false
	e.mu.Unlock()
}

// markExclusionsUnreadable records that the exclusion list could not be read,
// so IsExcluded stops letting auto-remediation act on hosts whose exemptions it
// cannot see. Cleared by the next successful load.
func (e *Engine) markExclusionsUnreadable() {
	e.mu.Lock()
	e.exclusionsUnreadable = true
	e.mu.Unlock()
}

// ─── Rule management ─────────────────────────────────────────────────────────

// GetRules returns all remediation rules.
func (e *Engine) GetRules() []*RemediationRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]*RemediationRule, len(e.rules))
	copy(out, e.rules)
	return out
}

// GetExecutionLogs returns recent execution logs from DB or in-memory.
func (e *Engine) GetExecutionLogs(ctx context.Context, limit int) ([]ExecutionLog, error) {
	if e.pool != nil {
		return e.fetchLogsFromDB(ctx, limit)
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]ExecutionLog, 0, limit)
	for i := len(e.logs) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, e.logs[i])
	}
	return out, nil
}

// EnableRule sets the enabled state of a rule by ID.
// EnableRule toggles a rule, in the table and in memory.
//
// 戻り値を (見つかったか, error) にした。**「そのルールが無い」と
// 「切り替えを保存できなかった」は運用者の打ち手が違う。**
// 以前は戻り値が無く、存在しない ID を渡しても 200 が返っていた。
//
// 自動対応を止めるつもりで無効化した人にとって、保存できていないことは
// **止まっていないこと**を意味する。黙って成功にしない。
func (e *Engine) EnableRule(ctx context.Context, id string, enabled bool) (bool, error) {
	// **組み込みルールは表に行が無いので、切り替えを保存できない。**
	// メモリ上は切り替えるが、再起動で戻ることを呼び出し側へ返す。
	// 自動対応を止めるつもりで無効化した人に、**止まっていない**ことが
	// 届かないのがいちばん悪い。
	if builtinIDs()[id] {
		e.mu.Lock()
		for _, r := range e.rules {
			if r.ID == id {
				r.Enabled = enabled
				break
			}
		}
		e.mu.Unlock()
		return true, ErrBuiltinNotPersisted
	}
	if e.pool == nil {
		return false, errors.New("remediation: 切り替えを保存できません（保存先がありません）")
	}
	tag, err := e.pool.Exec(ctx,
		`UPDATE remediation_rules SET enabled=$2, updated_at=NOW() WHERE id=$1::uuid`, id, enabled)
	if err != nil {
		return false, fmt.Errorf("remediation: 切り替えを保存できません: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.rules {
		if r.ID == id {
			r.Enabled = enabled
			break
		}
	}
	return true, nil
}

// GetRuleByID returns a rule by ID.
func (e *Engine) GetRuleByID(id string) (*RemediationRule, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, r := range e.rules {
		if r.ID == id {
			return r, true
		}
	}
	return nil, false
}

// DryRun simulates triggering all rules against a test event without executing actions.
func (e *Engine) DryRun(eventType string, severity int, tags []string) []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var matched []string
	for _, rule := range e.rules {
		if rule.Enabled && e.triggerMatches(rule.Trigger, eventType, severity, tags) {
			matched = append(matched, rule.Name)
		}
	}
	return matched
}

// ─── Internal helpers ─────────────────────────────────────────────────────────

func (e *Engine) triggerMatches(trigger RuleTrigger, eventType string, severity int, tags []string) bool {
	if trigger.EventType != "" && !strings.EqualFold(trigger.EventType, eventType) {
		return false
	}
	if severity < trigger.MinSeverity {
		return false
	}
	if len(trigger.Tags) > 0 {
		matched := false
		for _, rt := range trigger.Tags {
			for _, at := range tags {
				if tagMatches(rt, at) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// observeRule は観察モードの実行ログを作る。**アクションを 1 つも呼ばない**
// （dispatchAction を通らない）。各アクションには、本動作なら送ったはずの対象を書く。
//
// 送らなかったことを「失敗」にも「抑止」にもしない。抑止（Suppressed）は Gatekeeper が
// 安全弁で止めたことの意味なので、混ぜると「隔離が除外で止まった件数」が膨らむ。
func (e *Engine) observeRule(rule *RemediationRule, triggerID, agentID string, target AlertTarget) ExecutionLog {
	log := ExecutionLog{
		ID:         uuid.New().String(),
		RuleID:     rule.ID,
		RuleName:   rule.Name,
		TriggerID:  triggerID,
		AgentID:    agentID,
		ExecutedAt: time.Now(),
		Status:     ObservedStatus,
	}
	for _, a := range rule.Actions {
		if target.IsolationElsewhere && isIsolationAction(a.Type) {
			log.Actions = append(log.Actions, ActionResult{
				ActionType:         a.Type,
				Skipped:            true,
				IsolationElsewhere: true,
				Message:            observePrefix + ": " + isolationElsewhereMessage,
			})
			continue
		}
		log.Actions = append(log.Actions, ActionResult{
			ActionType: a.Type,
			Skipped:    true,
			Message:    observeMessage(a, agentID, target),
		})
	}
	slog.Info("remediation: rule matched in observe mode; nothing was sent",
		"rule", rule.Name, "agent_id", agentID, "hostname", target.Hostname,
		"alert_id", triggerID, "severity", target.Severity)
	return log
}

// observeMessage は「本動作なら何をしたか」を 1 行で書く。対象が無ければそう書く
// （本動作でも送られない —— actionQuarantineFile・actionKillProcess が断る）。
func observeMessage(a RemediationAction, agentID string, target AlertTarget) string {
	switch a.Type {
	case "isolate_network":
		return fmt.Sprintf("%s: would ask the isolation gatekeeper to isolate agent %s (host=%s)",
			observePrefix, agentID, target.Hostname)
	case "quarantine_file":
		path := firstNonEmpty(a.Params["file_path"], target.FilePath)
		if strings.TrimSpace(path) == "" {
			return observePrefix + ": would not quarantine (no target file path)"
		}
		return fmt.Sprintf("%s: would quarantine %s on agent %s (host=%s)",
			observePrefix, path, agentID, target.Hostname)
	case "kill_process":
		return fmt.Sprintf("%s: would kill pid=%q name=%s on agent %s",
			observePrefix, firstNonEmpty(a.Params["pid"], target.PID),
			firstNonEmpty(a.Params["process_name"], target.ProcessName), agentID)
	case "create_alert", "notify", "webhook":
		if req := a.Params["requires"]; req != "" {
			return fmt.Sprintf("%s: %s (only after %s succeeds)", observePrefix, a.Type, req)
		}
		return fmt.Sprintf("%s: %s", observePrefix, a.Type)
	default:
		return fmt.Sprintf("%s: %s", observePrefix, a.Type)
	}
}

// delayedOutcome は遅延付きアクションの結果。done が閉じた後に ok を読む。
type delayedOutcome struct {
	done chan struct{}
	ok   bool
}

func (e *Engine) executeRule(ctx context.Context, rule *RemediationRule, triggerID, agentID string) ExecutionLog {
	return e.executeRuleFor(ctx, rule, triggerID, agentID, AlertTarget{})
}

func (e *Engine) executeRuleFor(ctx context.Context, rule *RemediationRule, triggerID, agentID string, target AlertTarget) ExecutionLog {
	target.RuleName = rule.Name
	start := time.Now()
	log := ExecutionLog{
		ID:         uuid.New().String(),
		RuleID:     rule.ID,
		RuleName:   rule.Name,
		TriggerID:  triggerID,
		AgentID:    agentID,
		ExecutedAt: start,
	}

	if rule.RollbackTimeout > 0 {
		rollbackAt := start.Add(rule.RollbackTimeout)
		log.RollbackAt = &rollbackAt
	}

	successCount := 0
	// succeeded は、この実行で成功したアクションの種類。`requires` の判定に使う。
	succeeded := map[string]bool{}
	// pending は、遅延付きで予定に入れたアクションの結果を待つ口（種類ごと）。
	// 前段が遅延付きなら、後段は予定を組む時点では判定できないので、前段の
	// 終わりを待ってから判定する（#2208 の Codex の指摘）。
	pending := map[string]*delayedOutcome{}
	// removed は、この経路では送らないので外した隔離のアクション（IsolationElsewhere）。
	// それを前段に持つ見送りのメッセージに理由を書く。
	removed := map[string]bool{}
	for _, action := range rule.Actions {
		// ★隔離の判断が警報を作った側で済んでいるなら、隔離のアクションだけを外す
		// （台帳 P5-48）。成功に数えないので、`requires: isolate_network` の通知・警報は
		// 下で見送られる —— 「隔離した」と書く文面を、隔離していないのに送らない。
		if target.IsolationElsewhere && isIsolationAction(action.Type) {
			log.Actions = append(log.Actions, ActionResult{
				ActionType:         action.Type,
				Skipped:            true,
				IsolationElsewhere: true,
				Message:            isolationElsewhereMessage,
			})
			removed[action.Type] = true
			continue
		}
		// ★「requires」を付けたアクションは、名指しのアクションがこの実行で成功した
		// ときだけ走る。通知や警報の文面は「隔離した」「封じ込めた」と言い切るので、
		// 前段が抑止（ドライラン・除外・上限・スイッチ）や失敗で終わったときに走らせると、
		// 起きていないことを書く（P5-48。P5-44 と同じ形の嘘）。
		req := action.Params["requires"]
		prereq := pending[req]
		if req != "" && prereq == nil && !succeeded[req] {
			msg := fmt.Sprintf("skipped: requires %s, which did not succeed in this run", req)
			if removed[req] {
				msg = fmt.Sprintf("skipped: requires %s, which is decided by server-detect for this alert (not sent)", req)
			}
			log.Actions = append(log.Actions, ActionResult{
				ActionType: action.Type,
				Success:    false,
				Skipped:    true,
				Message:    msg,
			})
			continue
		}
		if action.Delay > 0 || prereq != nil {
			actionCopy := action
			out := &delayedOutcome{done: make(chan struct{})}
			pending[action.Type] = out
			safego.Go("remediation.Engine.executeRule", func() {
				defer close(out.done)
				if prereq != nil {
					select {
					case <-prereq.done:
					case <-ctx.Done():
						return
					}
					if !prereq.ok {
						slog.Info("remediation: delayed action skipped; its prerequisite did not succeed",
							"action", actionCopy.Type, "requires", req, "agent_id", agentID)
						return
					}
				}
				select {
				case <-time.After(actionCopy.Delay):
					out.ok = e.dispatchAction(ctx, actionCopy, agentID, triggerID, target).Success
				case <-ctx.Done():
					slog.Debug("remediation: delayed action cancelled", "action", actionCopy.Type, "agent_id", agentID)
				}
			})
			msg := fmt.Sprintf("scheduled with %s delay", action.Delay)
			if prereq != nil {
				msg += fmt.Sprintf(" after %s succeeds", req)
			}
			log.Actions = append(log.Actions, ActionResult{
				ActionType: action.Type,
				Success:    true,
				Message:    msg,
			})
			successCount++
			continue
		}

		result := e.dispatchAction(ctx, action, agentID, triggerID, target)
		log.Actions = append(log.Actions, result)
		if result.Success {
			successCount++
			succeeded[action.Type] = true
		}
	}

	log.Status = executionStatus(log.Actions, successCount, len(rule.Actions))

	slog.Info("remediation: rule executed",
		"rule", rule.Name, "agent_id", agentID, "status", log.Status)
	return log
}

// suppressedPrefix は Gatekeeper が安全弁で止めたときのメッセージの頭（解除は "un-" が前に付く）。
// dispatchAction はこれで Suppressed を立てる。文言を変えるときは両方を一緒に変えること
// （TestSuppressedIsolationIsNotRecordedAsFailure が止める）。
const suppressedPrefix = "isolation suppressed "

// executionStatus は 1 回の実行の status を決める。
//
//	success     すべてのアクションが成功した
//	suppressed  成功は 0 で、成功しなかったものはすべて安全弁による抑止か、
//	            その抑止を前段に持つ `requires` の見送り（壊れたものは無い）
//	failed      成功は 0 で、本当に失敗したアクションがある
//	partial     一部だけ成功した
//
// 以前は除外で止まった rem-001 が "failed" と記録され、壊れて送れなかった実行と
// 見分けられなかった（2026-12-03 検証 EC2 で実測。台帳 P5-48）。
//
// 隔離を外したアクション（IsolationElsewhere）があるときは、それを除いた残りで上を決め、
// 残りが success か「失敗の無い見送りだけ」なら isolation_elsewhere を付ける
// （IsolationElsewhereStatus）。残りに失敗・抑止・一部成功があればそちらを付ける。
func executionStatus(actions []ActionResult, successCount, total int) string {
	rest := make([]ActionResult, 0, len(actions))
	for _, a := range actions {
		if !a.IsolationElsewhere {
			rest = append(rest, a)
		}
	}
	if len(rest) == len(actions) {
		return baseExecutionStatus(actions, successCount, total)
	}
	s := baseExecutionStatus(rest, successCount, total-(len(actions)-len(rest)))
	switch s {
	case "success":
		return IsolationElsewhereStatus
	case "failed":
		for _, a := range rest {
			if !a.Success && !a.Skipped && !a.Suppressed {
				return s // 本当に失敗したアクションがある
			}
		}
		return IsolationElsewhereStatus // 残りは `requires` の見送りだけ
	}
	return s
}

func baseExecutionStatus(actions []ActionResult, successCount, total int) string {
	switch {
	case successCount == total:
		return "success"
	case successCount > 0:
		return "partial"
	}
	suppressed := false
	for _, a := range actions {
		switch {
		case a.Success, a.Skipped:
		case a.Suppressed:
			suppressed = true
		default:
			return "failed"
		}
	}
	if suppressed {
		return "suppressed"
	}
	return "failed"
}

func (e *Engine) dispatchAction(ctx context.Context, action RemediationAction, agentID, triggerID string, target AlertTarget) ActionResult {
	start := time.Now()
	result := ActionResult{ActionType: action.Type}

	switch action.Type {
	case "isolate_network":
		result.Success, result.Message = e.actionIsolateNetwork(ctx, agentID, triggerID)
		result.Suppressed = !result.Success && strings.HasPrefix(result.Message, suppressedPrefix)
	case "un_isolate_network":
		result.Success, result.Message = e.actionUnisolateNetwork(ctx, agentID, triggerID)
		result.Suppressed = !result.Success && strings.HasPrefix(result.Message, "un-"+suppressedPrefix)
	case "kill_process":
		pid := firstNonEmpty(action.Params["pid"], target.PID)
		name := firstNonEmpty(action.Params["process_name"], target.ProcessName)
		result.Success, result.Message = e.actionKillProcess(ctx, agentID, triggerID, pid, name)
	case "quarantine_file":
		path := firstNonEmpty(action.Params["file_path"], target.FilePath)
		result.Success, result.Message = e.actionQuarantineFile(ctx, agentID, triggerID, path)
	case "create_alert":
		title := action.Params["title"]
		if title == "" {
			title = "Auto-remediation triggered alert"
		}
		result.Success, result.Message = e.actionCreateAlert(ctx, agentID, triggerID, title)
	case "notify":
		msg := action.Params["message"]
		result.Success, result.Message = e.actionNotify(ctx, agentID, triggerID, msg, target)
	case "webhook":
		result.Success, result.Message = e.actionWebhook(ctx, action.Params, agentID, triggerID)
	default:
		result.Success = false
		result.Message = fmt.Sprintf("unknown action type: %s", action.Type)
	}

	result.Duration = time.Since(start)
	return result
}

// actionIsolateNetwork asks the Gatekeeper to isolate the endpoint.
//
// ここは以前 NATS へ直接 publish していて、成功の意味が「publish できた」だった。
// response_actions に行が残らず、安全弁も AUTO_RESPONSE_ENABLED も通らなかったため、
// 2026-08-13 に AUTO_ISOLATE_DRY_RUN=true の環境で実際に端末を隔離した。
// 送出は internal/isolation.Gatekeeper だけが行う。
func (e *Engine) actionIsolateNetwork(ctx context.Context, agentID, alertID string) (bool, string) {
	if e.isolator == nil {
		return false, "isolation gatekeeper not configured"
	}
	res, err := e.isolator.Isolate(ctx, isolation.Request{
		AgentID: agentID,
		Reason:  "auto-remediation",
		AlertID: alertID,
		Origin:  isolation.OriginRemediation,
		Label:   "remediation",
	})
	if err != nil {
		return false, fmt.Sprintf("isolation dispatch failed: %v", err)
	}
	if !res.Outcome.Executed() {
		// 抑止は失敗ではない。success=false にするのは「隔離されていない」ことを
		// 実行ログにも正しく残すため。理由は Message で読める。
		return false, fmt.Sprintf(suppressedPrefix+"(%s): %s", res.Outcome, res.Reason)
	}
	return true, fmt.Sprintf("isolation command sent to agent %s", agentID)
}

// actionUnisolateNetwork sends an un-isolation command (used by auto-rollback).
func (e *Engine) actionUnisolateNetwork(ctx context.Context, agentID, alertID string) (bool, string) {
	if e.isolator == nil {
		return false, "isolation gatekeeper not configured"
	}
	res, err := e.isolator.Unisolate(ctx, isolation.Request{
		AgentID: agentID,
		Reason:  "auto-remediation rollback",
		AlertID: alertID,
		Origin:  isolation.OriginRemediation,
		Label:   "remediation rollback",
	})
	if err != nil {
		return false, fmt.Sprintf("un-isolation dispatch failed: %v", err)
	}
	if !res.Outcome.Executed() {
		return false, fmt.Sprintf("un-"+suppressedPrefix+"(%s): %s", res.Outcome, res.Reason)
	}
	return true, fmt.Sprintf("un-isolation command sent to agent %s", agentID)
}

func (e *Engine) actionKillProcess(ctx context.Context, agentID, alertID, pid, name string) (bool, string) {
	// ★pid が無いなら送らない。以前は `ParseUint` の失敗を捨てて **PID 0** を送っていた
	// （組み込みの rem-002 は process_name しか渡さず、pid は常に空だった）。端末の
	// selfguard が「無効な PID 0」で断るので害は無かったが、実行ログは「送った」を
	// 成功として残し、何も終了していないのに封じ込めたように見えた（P5-48）。
	pidNum, err := strconv.ParseUint(pid, 10, 32)
	if err != nil || pidNum == 0 {
		return false, fmt.Sprintf("kill process not sent: no target pid (pid=%q name=%s)", pid, name)
	}
	if e.natsConn == nil {
		return false, "NATS not available"
	}
	subject := fmt.Sprintf("commands.%s.kill_process", agentID)
	payload, _ := json.Marshal(map[string]interface{}{
		"agent_id": agentID,
		"pid":      uint32(pidNum),
		"reason":   fmt.Sprintf("auto-remediation (alert=%s process=%s)", alertID, name),
	})
	if err := e.natsConn.Publish(subject, payload); err != nil {
		return false, fmt.Sprintf("NATS publish failed: %v", err)
	}
	return true, fmt.Sprintf("kill process command sent (pid=%s name=%s)", pid, name)
}

func (e *Engine) actionQuarantineFile(ctx context.Context, agentID, alertID, filePath string) (bool, string) {
	// ★パスが無いなら送らない。組み込みの rem-003 は file_path を渡しておらず、
	// 空のパスの検疫を送っていた（端末は開けずに失敗を返す。P5-48）。
	if strings.TrimSpace(filePath) == "" {
		return false, "quarantine not sent: no target file path"
	}
	if e.natsConn == nil {
		return false, "NATS not available"
	}
	subject := fmt.Sprintf("commands.%s.quarantine_file", agentID)
	payload, _ := json.Marshal(map[string]interface{}{
		"agent_id": agentID,
		"path":     filePath,
		"alert_id": alertID,
	})
	if err := e.natsConn.Publish(subject, payload); err != nil {
		return false, fmt.Sprintf("NATS publish failed: %v", err)
	}
	return true, fmt.Sprintf("quarantine command sent for %s", filePath)
}

func (e *Engine) actionCreateAlert(ctx context.Context, agentID, triggerID, title string) (bool, string) {
	if e.pool == nil {
		return true, "alert creation skipped (no DB)"
	}
	// alerts に type 列は無い(id/rule_id/agent_id/severity/status/title/
	// description/source/... )。以前は存在しない type 列を指定していて INSERT が
	// 42703 で常時失敗し、自動修復アクションのアラートが保存されていなかった。
	// 分類は source 列で表す。
	_, err := e.pool.Exec(ctx,
		`INSERT INTO alerts (rule_key, agent_id, title, severity, status, source, tenant_id)
		 VALUES ('detector:auto_remediation', $1::uuid, $2, 7, 'open', 'auto_remediation', `+store.AlertTenantFromAgentSQL("$1::uuid")+`)
		 ON CONFLICT DO NOTHING`,
		agentID, title,
	)
	if err != nil {
		return false, fmt.Sprintf("DB insert failed: %v", err)
	}
	return true, "auto-remediation alert created"
}

func (e *Engine) actionNotify(ctx context.Context, agentID, triggerID, message string, target AlertTarget) (bool, string) {
	if e.notifier != nil {
		if e.notifier.EnabledChannels() == 0 {
			return false, "notify: no notification channel is enabled"
		}
		sev := target.Severity
		if sev <= 0 {
			sev = 7
		}
		res := e.notifier.Notify(ctx, &notification.AlertNotification{
			AlertID:   triggerID,
			Title:     "[自動対応] " + message,
			Severity:  sev,
			Status:    "open",
			Hostname:  target.Hostname,
			RuleName:  firstNonEmpty(target.RuleName, "auto-remediation"),
			Summary:   message,
			CreatedAt: time.Now().UTC(),
		})
		switch {
		case res.Sent > 0 && res.Failed == 0:
			return true, fmt.Sprintf("notify: sent to %d channel(s)", res.Sent)
		case res.Sent > 0:
			return true, fmt.Sprintf("notify: sent to %d channel(s), failed on %d (%s)", res.Sent, res.Failed, strings.Join(res.FailedNames, ","))
		case res.Eligible == 0:
			return false, fmt.Sprintf("notify: no channel accepts severity %d", sev)
		default:
			return false, fmt.Sprintf("notify: all %d channel(s) failed (%s)", res.Failed, strings.Join(res.FailedNames, ","))
		}
	}
	if e.natsConn == nil {
		slog.Info("remediation notify (no NATS)", "agent_id", agentID, "message", message)
		return true, "notification logged (NATS unavailable)"
	}
	payload, err := json.Marshal(map[string]string{
		"type": "remediation_notify", "agent_id": agentID, "trigger_id": triggerID, "message": message,
	})
	if err != nil {
		return false, fmt.Sprintf("notify: encode failed: %v", err)
	}
	if err := e.natsConn.Publish("remediation.notifications", payload); err != nil {
		return false, fmt.Sprintf("NATS publish failed: %v", err)
	}
	return true, "notification published (remediation.notifications)"
}

// actionWebhook POSTs a JSON payload to the configured external URL.
// Required param: "url". Optional: "method" (default POST), "timeout_seconds" (default 10).
// The payload includes agent_id, trigger_id, timestamp, and any extra k/v in params.
func (e *Engine) actionWebhook(ctx context.Context, params map[string]string, agentID, triggerID string) (bool, string) {
	targetURL := params["url"]
	if targetURL == "" {
		return false, "webhook: url param is required"
	}

	method := params["method"]
	if method == "" {
		method = http.MethodPost
	}

	timeoutSec := 10
	if s := params["timeout_seconds"]; s != "" {
		var n int
		if cnt, _ := fmt.Sscanf(s, "%d", &n); cnt == 1 && n > 0 {
			timeoutSec = n
		}
	}

	body := map[string]interface{}{
		"agent_id":   agentID,
		"trigger_id": triggerID,
		"timestamp":  time.Now().UTC().Format(time.RFC3339),
		"source":     "edr-remediation-engine",
	}
	for k, v := range params {
		if k != "url" && k != "method" && k != "timeout_seconds" {
			body[k] = v
		}
	}

	data, err := json.Marshal(body)
	if err != nil {
		return false, fmt.Sprintf("webhook: marshal failed: %v", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, targetURL, bytes.NewReader(data))
	if err != nil {
		return false, fmt.Sprintf("webhook: request creation failed: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-EDR-Source", "remediation-engine")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, fmt.Sprintf("webhook: HTTP request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Sprintf("webhook: server returned HTTP %d", resp.StatusCode)
	}
	return true, fmt.Sprintf("webhook: delivered to %s (HTTP %d)", targetURL, resp.StatusCode)
}

// scheduleRollback starts a goroutine that auto-un-isolates an agent after timeout.
func (e *Engine) scheduleRollback(timeout time.Duration, executionID, agentID string) {
	rollbackCtx, cancel := context.WithCancel(context.Background())
	entry := &rollbackEntry{
		cancel:      cancel,
		executionID: executionID,
		agentID:     agentID,
		scheduledAt: time.Now().UTC(),
	}
	e.pendingRollbacks.Store(executionID, entry)

	safego.Go("remediation.Engine.scheduleRollback", func() {
		select {
		case <-time.After(timeout):
			// Timeout expired without analyst approval → execute rollback
			e.pendingRollbacks.Delete(executionID)
			ok, msg := e.actionUnisolateNetwork(context.Background(), agentID, executionID)
			slog.Info("remediation: auto-rollback executed",
				"execution_id", executionID, "agent_id", agentID,
				"success", ok, "message", msg)

			// Mark rollback done in in-memory log
			e.mu.Lock()
			for i, l := range e.logs {
				if l.ID == executionID {
					e.logs[i].RollbackDone = true
					break
				}
			}
			e.mu.Unlock()

		case <-rollbackCtx.Done():
			// Analyst approved → rollback cancelled
		}
	})

	slog.Info("remediation: rollback scheduled",
		"execution_id", executionID, "agent_id", agentID, "timeout", timeout)
}

// executionIsolated returns true if the log contains a successful isolate_network action.
func (e *Engine) executionIsolated(log ExecutionLog) bool {
	for _, a := range log.Actions {
		if a.ActionType == "isolate_network" && a.Success {
			return true
		}
	}
	return false
}

func (e *Engine) persistLog(ctx context.Context, log ExecutionLog) {
	exists := store.TableIsThere(ctx, e.pool, "remediation_logs")
	if !exists {
		return
	}

	actionsJSON := buildActionsJSON(log.Actions)
	_, err := e.pool.Exec(ctx,
		`INSERT INTO remediation_logs
		 (id, rule_id, rule_name, trigger_id, agent_id, actions_result, status, executed_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		log.ID, log.RuleID, log.RuleName, log.TriggerID,
		nullableUUID(log.AgentID), actionsJSON, log.Status, log.ExecutedAt,
	)
	if err != nil {
		slog.Warn("remediation: failed to persist log", "log_id", log.ID, "error", err)
	}
}

func (e *Engine) fetchLogsFromDB(ctx context.Context, limit int) ([]ExecutionLog, error) {
	exists := store.TableIsThere(ctx, e.pool, "remediation_logs")
	if !exists {
		return e.localLogs(limit), nil
	}

	if limit <= 0 {
		limit = 50
	}
	rows, err := e.pool.Query(ctx,
		`SELECT id, rule_id, rule_name, trigger_id, COALESCE(agent_id::text,''), status, executed_at
		 FROM remediation_logs ORDER BY executed_at DESC LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch remediation logs: %w", err)
	}
	defer rows.Close()

	var out []ExecutionLog
	for rows.Next() {
		var l ExecutionLog
		if err := rows.Scan(&l.ID, &l.RuleID, &l.RuleName, &l.TriggerID, &l.AgentID, &l.Status, &l.ExecutedAt); err != nil {
			slog.Warn("remediation: failed to scan log row", "error", err)
			continue
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (e *Engine) localLogs(limit int) []ExecutionLog {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]ExecutionLog, 0, limit)
	for i := len(e.logs) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, e.logs[i])
	}
	return out
}

func buildActionsJSON(actions []ActionResult) string {
	if len(actions) == 0 {
		return "[]"
	}
	var sb strings.Builder
	sb.WriteString("[")
	for i, a := range actions {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(fmt.Sprintf(
			`{"action_type":%q,"success":%v,"suppressed":%v,"skipped":%v,"isolation_elsewhere":%v,"message":%q}`,
			a.ActionType, a.Success, a.Suppressed, a.Skipped, a.IsolationElsewhere, a.Message,
		))
	}
	sb.WriteString("]")
	return sb.String()
}

func nullableUUID(id string) interface{} {
	if id == "" {
		return nil
	}
	return id
}
