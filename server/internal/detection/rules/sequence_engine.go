// Package rules — sequence_engine.go
//
// SequenceEngine implements time-window correlation for behavioral rules.
//
// Rule content format (YAML-like key:value, one directive per line):
//
//	window:    60s           # observation window duration
//	threshold: 5             # how many events must occur to trigger
//	event_type: auth         # filter: only process events of this type
//	field:     eventName     # field to inspect
//	value:     login_failure # field must contain this string (case-insensitive)
//	value_any: rdp,smb,winrm # field matches if it contains ANY of these (comma-separated, case-insensitive)
//	group_by:  agentId       # partition counters by this field (default: agent_id)
//	distinct:  true          # count distinct field values (default: false)
//	distinct_field: dstPort  # which field to count distinct values of (default: field)
//	cooldown:  5m            # min interval between fires for the same group key
//	                         # (default: defaultSequenceCooldown; "0" allows re-fires)
//	exclude_parent_image: /snap/amazon-ssm-agent/*/amazon-ssm-agent  # 親の実行ファイル（フルパス、
//	                         # path.Match、カンマ区切り）がこれに一致するイベントは数えない
//	dst_scope: internal      # 宛先が内部アドレスのイベントだけを数える（値は internal のみ）
//
// ── Staged (kill-chain) rules ────────────────────────────────────────────────
// A SECOND rule shape detects a multi-stage kill chain: distinct attack stages
// occurring (optionally in order) within the window, rather than N repetitions of
// one condition. This catches chains whose individual steps are each below the
// single-event alerting bar but together signal hands-on-keyboard intrusion.
//
//	window:   10m            # observation window
//	stages:   3              # number of stages; enables staged mode
//	ordered:  true           # require stages in temporal order (default false = all-present)
//	event_type: process      # filter (as above)
//	field:    commandLine    # field each stage is matched against
//	stage_1:  whoami, nltest, net group       # stage 1 SUBSTRING tokens (OR; comma-separated)
//	stage_2:  reg save, lsadump, ntdsutil      # stage 2 tokens
//	stage_3:  psexec, winrs, wmic /node        # stage 3 tokens
//	stage_1_count: 5         # events a stage needs (default 1; invalid = malformed rule)
//	                         # fires when stage_N_count events match EACH stage within the window
//	                         # (and, if ordered, stage_1 before stage_2 before …)
//
// Staged rules use SUBSTRING matching (like `value`), so authors pick specific
// tokens ("reg save", not "reg") to keep false positives low. A staged rule needs
// window + stages (threshold is implied = number of stages).
//
// ALL directives are optional except window + (threshold OR stages).
// If neither field/value is set the engine counts all matching event_type events.
//
// Thread-safety: all exported methods are safe for concurrent use.
package rules

import (
	"errors"
	"fmt"
	"log/slog"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// errNotSequenceRule marks a behavioral rule that simply is not a sequence
// rule, as distinct from one that is malformed. The caller skips the first
// silently and reports the second; conflating them is how a kill-chain rule
// with a typo disappeared without a word.
var errNotSequenceRule = errors.New("not a sequence rule")

// timedEvent is a lightweight snapshot stored in the ring buffer.
type timedEvent struct {
	ts        time.Time
	agentID   string
	eventType string
	// tenant は端末のテナント（段階 2）。"" は不明。テナントのルールは、同じテナントの
	// イベントだけを数える（groupKeyFor）。
	tenant string
	fields map[string]string // lowercased field → lowercased value
}

// sequenceRule is a parsed behavioral sequence rule.
type sequenceRule struct {
	rule            *DetectionRule
	window          time.Duration
	threshold       int
	eventTypeFilter string // "" = all
	field           string
	value           string
	valueAny        []string // field matches if it contains ANY of these (case-insensitive); empty = unused
	groupBy         string   // field name used to partition counters (default "agent_id")
	distinct        bool
	distinctField   string
	cooldown        time.Duration   // minimum interval between successive fires for the same group key
	stages          []sequenceStage // non-empty = staged kill-chain rule (overrides threshold counting)
	ordered         bool            // staged: require stages in temporal order
	// excludeParentImages は `exclude_parent_image:` のパターン（フルパス、
	// path.Match の書式）。親の実行ファイルがこれに一致するイベントは数えない。
	// 親の**フルパス**でだけ外す（ビーコン除外と同じ方針。beacon_exclude_image.go）。
	excludeParentImages []string
	// internalDstOnly は `dst_scope: internal`。宛先が内部アドレスのイベントだけを数える。
	internalDstOnly bool
}

// sequenceStage is one stage of a staged kill-chain rule: a set of substring
// tokens matched (OR) against a field. eventType/field are per-stage overrides
// (stage_N_event_type / stage_N_field) that fall back to the rule-level
// event_type/field when empty — this lets one kill chain cross heterogeneous
// event types (e.g. process commandline → wmi_activity Type → named_pipe
// PipeName → create_remote_thread TargetImage), which a single rule-wide field
// cannot express since each event type populates different fields.
type sequenceStage struct {
	tokens    []string // lowercased substring tokens; event matches the stage if field contains ANY
	eventType string   // "" = fall back to the rule's event_type
	field     string   // "" = fall back to the rule's field
	// exclude drops events that would otherwise match this stage, tested against
	// excludeField (defaulting to the stage's own field). It exists because some
	// events are the right *kind* yet cannot be the thing the rule is looking for.
	//
	// The case that motivated it: brute-force rules count auth failures, but a
	// failure whose reason is "password has expired" or "password must be changed"
	// is not a guess — those responses require the submitted password to have been
	// CORRECT. An attacker guessing passwords never sees them. Counting them made
	// benign password-expiry clusters (which every fleet produces daily) look like
	// credential attacks. Excluding them removes false positives without touching
	// what the rule can still detect.
	exclude      []string
	excludeField string
	// count はこの段階が成り立つのに要るイベントの件数（`stage_N_count:`、既定 1）。
	//
	// ★**この指定は書かれていたのに、読まれていなかった**（2026-11-24 に見つけた）。
	// 「ブルートフォース成功（失敗 6 回→成功）」「探索バースト→横展開（5 回）」
	// 「認証失敗多発→権限昇格（5 回）」はどれも `stage_1_count` を書いているが、
	// エンジンは失敗 1 件でこの段階を満たしたことにしていた。つまり**パスワードを 1 回
	// 間違えてからログインしただけで「ブルートフォース成功」が鳴り得た**。試験も同じ
	// 書式を書いていたが、件数を下回る形を試していなかったので気づかなかった。
	count int
}

// SequenceEngine maintains per-agent event ring buffers and evaluates
// time-window correlation rules against them.
type SequenceEngine struct {
	mu    sync.Mutex
	rules []*sequenceRule
	// buffers maps groupKey → []timedEvent (append-only, pruned lazily)
	buffers map[string][]timedEvent
	// lastFire maps groupKey → time of most recent alert fire (for cooldown)
	lastFire map[string]time.Time
	// maxWindow is the largest window across all rules; used for pruning.
	maxWindow time.Duration
	// malformed counts rules that meant to be sequence rules and could not be
	// parsed at the last load.
	malformed int
	// platformOff は OS の絞り込み（RuleEngine.SetPlatformGate）を切ったか。
	// ゼロ値（false）が「絞る」なので、NewSequenceEngine を通らない組み立てでも絞る。
	platformOff bool
}

// setPlatformGate は RuleEngine.SetPlatformGate から呼ぶ。
func (e *SequenceEngine) setPlatformGate(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.platformOff = !on
}

// NewSequenceEngine creates an empty SequenceEngine.
func NewSequenceEngine() *SequenceEngine {
	return &SequenceEngine{
		buffers:  make(map[string][]timedEvent),
		lastFire: make(map[string]time.Time),
	}
}

// LoadRules replaces the current sequence rule set.
func (e *SequenceEngine) LoadRules(rules []*DetectionRule) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.rules = nil
	e.maxWindow = 0

	malformed := 0
	for _, r := range rules {
		if r.Type != "behavioral" || !r.Enabled {
			continue
		}
		sr, err := parseSequenceRule(r)
		if err != nil {
			// Two different things arrive here and they were treated alike.
			//
			// errNotSequenceRule means the rule is a plain key:value
			// behavioral rule and belongs to another evaluator — skipping is
			// right. Anything else means the author wrote `window:` and
			// `threshold:`/`stages:`, meant a sequence rule, and got one
			// character wrong. That rule was dropped here without a word, so
			// a kill-chain rule with `window: 5x` simply never fired and
			// nothing anywhere said so.
			if !errors.Is(err, errNotSequenceRule) {
				slog.Warn("シーケンスルールを解釈できませんでした(未評価)",
					"rule", r.Name, "id", r.ID, "error", err)
				malformed++
			}
			continue
		}
		e.rules = append(e.rules, sr)
		if sr.window > e.maxWindow {
			e.maxWindow = sr.window
		}
	}
	e.malformed = malformed
	if malformed > 0 {
		slog.Warn("解釈できないシーケンスルールがあります", "loaded", len(e.rules), "malformed", malformed)
	}
}

// Malformed reports how many behavioral rules looked like sequence rules and
// could not be parsed at the last load. Zero is the only healthy value: each
// one is a rule an operator wrote, enabled, and believes is running.
func (e *SequenceEngine) Malformed() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.malformed
}

// Observe records a new event and returns any sequence rule matches.
// evt must be the flat map produced by EventEnvelope.FlatMap().
func (e *SequenceEngine) Observe(agentID, eventType string, evt map[string]any) []*RuleMatch {
	return e.observeAt(agentID, eventType, evt, time.Now())
}

// ObserveForTenant は Observe に端末のテナントを足したもの（段階 2）。共有のルールは
// 今までどおり全テナントのイベントで、テナントのルールはそのテナントのイベントだけで
// 数える。tenant が "" ならテナントのルールには入らない。
func (e *SequenceEngine) ObserveForTenant(agentID, eventType, tenant string, evt map[string]any) []*RuleMatch {
	return e.observeAtForTenant(agentID, eventType, tenant, evt, time.Now())
}

// ObserveForTenantAt は ObserveForTenant を、イベントが端末で起きた時刻で数えるもの。
// 窓・クールダウン・刈り込みはすべてこの時刻で測る（状態付き検知器と同じ）。
// 処理した時刻で数えると、止まっていた間の溜まりや端末が後からまとめて送った分を
// 流し直すたびに、数分ぶんのイベントが 1 つの短い窓に入って鳴る。
//
// at がゼロなら処理した時刻を使う。端末の時計が進みすぎている分（処理した時刻より
// 先）は処理した時刻で頭打ちにする —— 未来の時刻を入れると、その端末の窓が
// 先へ進み、刈り込みで同じ群の正しいイベントを落とすため。
func (e *SequenceEngine) ObserveForTenantAt(agentID, eventType, tenant string, evt map[string]any, at time.Time) []*RuleMatch {
	return e.observeAtForTenant(agentID, eventType, tenant, evt, sequenceClock(at, time.Now()))
}

// sequenceClock は時間窓を数える時刻を決める（ObserveForTenantAt を参照）。
func sequenceClock(at, wall time.Time) time.Time {
	if at.IsZero() || at.After(wall) {
		return wall
	}
	return at
}

// observeAt is the time-injectable core of Observe (tests pass controlled
// timestamps to exercise multi-minute, low-and-slow correlation windows).
func (e *SequenceEngine) observeAt(agentID, eventType string, evt map[string]any, now time.Time) []*RuleMatch {
	return e.observeAtForTenant(agentID, eventType, "", evt, now)
}

func (e *SequenceEngine) observeAtForTenant(agentID, eventType, tenant string, evt map[string]any, now time.Time) []*RuleMatch {
	e.mu.Lock()
	defer e.mu.Unlock()

	if len(e.rules) == 0 {
		return nil
	}

	// Build a lightweight snapshot
	te := timedEvent{
		ts:        now,
		agentID:   agentID,
		eventType: eventType,
		tenant:    tenant,
		fields:    flattenToStrings(evt),
	}

	// Find the group keys this event belongs to across all rules,
	// add to each relevant buffer.
	groupKeys := e.groupKeysForEvent(te)
	for gk := range groupKeys {
		e.buffers[gk] = insertByTime(e.buffers[gk], te)
	}

	// Prune stale events from all touched buffers. 基準は群で一番新しい時刻
	// （遅れて届いた 1 件の時刻で刈ると、まだ要る新しい側を残し、要らない古い側を
	// 刈れない。逆に遅れた 1 件のせいで新しい側を落とすこともない）。
	for gk := range groupKeys {
		buf := e.buffers[gk]
		if len(buf) == 0 {
			continue
		}
		hw := buf[len(buf)-1].ts
		if now.After(hw) {
			hw = now
		}
		e.buffers[gk] = pruneOlderThan(buf, hw.Add(-e.maxWindow-sequenceLateGrace))
	}

	// Evaluate rules
	var matches []*RuleMatch
	for _, sr := range e.rules {
		gk, ok := e.groupKeyFor(sr, te)
		if !ok {
			continue // this event has no value for the rule's partition field
		}
		buf := e.buffers[gk]
		if buf == nil {
			continue
		}

		// Skip if within cooldown period for this group key. 判定は数える窓の
		// 終わりの時刻ごとに行う（evaluateWindowsContaining）。遅れて届いた 1 件の
		// 時刻はクールダウンの内でも、それを含む後ろの窓の終わりは外のことがある
		// （#2209 の Codex の指摘）。
		inCooldown := func(end time.Time) bool { return false }
		if sr.cooldown > 0 {
			if last, fired := e.lastFire[gk]; fired {
				inCooldown = func(end time.Time) bool { return end.Sub(last) < sr.cooldown }
				// 届いた 1 件より新しいイベントが無ければ、数える窓は now で終わる 1 つだけ。
				if inCooldown(now) && !buf[len(buf)-1].ts.After(now) {
					continue
				}
			}
		}

		// ★**前置きフィルタ。** 本評価は O(バッファ長 × ステージ数) で、
		// 忙しい端末では 1 イベントあたり 160 万回まわる（検証EC2 実測:
		// 22 ルール × 36,000 件 × 約2 ステージ）。profile では
		// SequenceEngine が detection の CPU の 95% を占めていた。
		//
		// いま届いたイベントが判定に寄与しないなら、真に転じることはない。
		// **上限（件数キャップ）と違い、検知は 1 件も落ちない** ——
		// キャップは密な端末で古いイベントを落とし、遅いキルチェーンを
		// 取り逃がす。
		if !e.eventCanMakeRuleTrue(sr, te) {
			continue
		}

		fireAt, ok := e.evaluateWindowsContaining(sr, buf, now, inCooldown)
		if ok {
			// 遅れて届いた所見でクールダウンを後ろへ戻さない。
			if last, fired := e.lastFire[gk]; !fired || fireAt.After(last) {
				e.lastFire[gk] = fireAt
			}
			matches = append(matches, &RuleMatch{
				RuleID:      sr.rule.ID,
				RuleName:    sr.rule.Name,
				RuleType:    "behavioral",
				Severity:    sr.rule.Severity,
				Title:       fmt.Sprintf("[BEHAVIORAL] %s", sr.rule.Name),
				Description: sequenceMatchDescription(sr),
				MITRETags:   sr.rule.MITRETags,
				AutoIsolate: sr.rule.AutoIsolate,
				AutoKill:    sr.rule.AutoKill,
				Sequence:    true,
			})
		}
	}
	return matches
}

// sequenceMatchDescription builds a human-readable alert description appropriate
// to the rule shape (staged kill chain vs. threshold count).
func sequenceMatchDescription(sr *sequenceRule) string {
	if len(sr.stages) > 0 {
		order := "順不同"
		if sr.ordered {
			order = "順序付き"
		}
		return fmt.Sprintf("キルチェーン '%s' を検知: %d段階の攻撃シーケンス(%s)が %s 以内に連鎖しました",
			sr.rule.Name, len(sr.stages), order, sr.window)
	}
	return fmt.Sprintf("振る舞いルール '%s' に一致: %d件のイベントが %s 以内に検出されました",
		sr.rule.Name, sr.threshold, sr.window)
}

// evaluateWindowsContaining は、時刻 now のイベントを含みうる窓をすべて数える。
// 普段（now が群で一番新しい）は now で終わる窓 1 つだけ。遅れて届いた 1 件は、
// 自分より新しく now＋窓 以内にあるイベントの時刻で終わる窓にも入るので、それらも
// 数え直す（#2209 の Codex の指摘: T に 99 件の後で T−1 秒の 1 件が届くと、T で終わる
// 窓に 100 件が揃う）。各窓はそれぞれの終わりを上限にするので、関係のない未来の
// イベントは数えない。鳴ったら、鳴った窓の終わりの時刻を返す。
func (e *SequenceEngine) evaluateWindowsContaining(sr *sequenceRule, buf []timedEvent, now time.Time, inCooldown func(time.Time) bool) (time.Time, bool) {
	if !inCooldown(now) && e.evaluateSequenceRule(sr, buf, now) {
		return now, true
	}
	// 時刻順に届いた普段のイベントは、これより新しいものが無いので後ろの窓は無い。
	// バッファ全体をなめない（#2209 の Codex の指摘。エンジン全体の錠を持ったまま回る）。
	if len(buf) == 0 || !buf[len(buf)-1].ts.After(now) {
		return time.Time{}, false
	}
	limit := now.Add(sr.window)
	first := sort.Search(len(buf), func(i int) bool { return buf[i].ts.After(now) })
	var prev time.Time
	for i := first; i < len(buf); i++ {
		end := buf[i].ts
		if end.After(limit) {
			break
		}
		if end.Equal(prev) {
			continue
		}
		prev = end
		if inCooldown(end) {
			continue
		}
		if e.evaluateSequenceRule(sr, buf, end) {
			return end, true
		}
	}
	return time.Time{}, false
}

// evaluateSequenceRule checks whether the buffer satisfies the rule's
// threshold within its window.
//
// 窓は「いま届いたイベントの時刻で終わる区間」[now−window, now] で数える。
// イベントの時刻で数えるので、遅れて届いた 1 件の時刻より新しいイベントが
// バッファに居ることがある（#2209 の Codex の指摘）。それは窓の外なので数えない。
// buf は時刻順（insertByTime）。
func (e *SequenceEngine) evaluateSequenceRule(sr *sequenceRule, buf []timedEvent, now time.Time) bool {
	cutoff := now.Add(-sr.window)
	// 窓の上限より新しい分を外す（時刻順なので末尾を切るだけ）。
	end := len(buf)
	for end > 0 && buf[end-1].ts.After(now) {
		end--
	}
	buf = buf[:end]

	if len(sr.stages) > 0 {
		return e.evaluateStaged(sr, buf, cutoff)
	}

	if sr.distinct {
		// Count distinct values of distinctField within the window
		seen := make(map[string]struct{})
		df := sr.distinctField
		if df == "" {
			df = sr.field
		}
		for i := len(buf) - 1; i >= 0; i-- {
			ev := buf[i]
			if ev.ts.Before(cutoff) {
				break
			}
			if !matchesFilter(sr, ev) {
				continue
			}
			if v, ok := ev.fields[df]; ok {
				seen[v] = struct{}{}
			}
		}
		return len(seen) >= sr.threshold
	}

	// Count matching events within the window
	count := 0
	for i := len(buf) - 1; i >= 0; i-- {
		ev := buf[i]
		if ev.ts.Before(cutoff) {
			break
		}
		if matchesFilter(sr, ev) {
			count++
		}
	}
	return count >= sr.threshold
}

// evaluateStaged reports whether the buffer satisfies a staged kill-chain rule:
// at least one in-window event matches EACH stage. When sr.ordered, the stages must
// appear in temporal order (a subsequence) — stage_1 before stage_2 before … . buf is
// in append (chronological) order.
func (e *SequenceEngine) evaluateStaged(sr *sequenceRule, buf []timedEvent, cutoff time.Time) bool {
	// 各段階はその件数（stage_N_count、既定 1）が揃って初めて成り立つ。
	if sr.ordered {
		stageIdx, hits := 0, 0
		for i := range buf {
			ev := buf[i]
			if ev.ts.Before(cutoff) {
				continue
			}
			if !e.stageEventField(sr, stageIdx, ev, func(v string) bool { return stageMatches(sr.stages[stageIdx], v) }) {
				continue
			}
			hits++
			if hits < stageCount(sr.stages[stageIdx]) {
				continue
			}
			stageIdx, hits = stageIdx+1, 0
			if stageIdx == len(sr.stages) {
				return true
			}
		}
		return false
	}

	hits := make([]int, len(sr.stages))
	remaining := len(sr.stages)
	for i := range buf {
		ev := buf[i]
		if ev.ts.Before(cutoff) {
			continue
		}
		for s := range sr.stages {
			if hits[s] >= stageCount(sr.stages[s]) {
				continue
			}
			if e.stageEventField(sr, s, ev, func(v string) bool { return stageMatches(sr.stages[s], v) }) {
				hits[s]++
				if hits[s] == stageCount(sr.stages[s]) {
					remaining--
					if remaining == 0 {
						return true
					}
				}
			}
		}
	}
	return false
}

// eventCanMakeRuleTrue は、いま届いたイベントがこのルールの判定を
// **偽から真に転じさせうるか**を返す。偽なら evaluateSequenceRule を丸ごと
// 飛ばせる。
//
// ■ なぜ飛ばして安全なのか
//
// 判定は「窓の中のイベント集合」だけで決まる。今回の観測で集合に起きる変化は
// 2 つだけで、どちらも**真に転じさせない**:
//
//	新イベントの追加  そのイベントが判定に寄与しないなら、集合の「寄与する
//	                  部分」は変わらない
//	prune による削除  削るだけなので、真だったものが偽になることはあっても
//	                  逆は無い
//
// ■ ★ 述語はルールの型ごとに違う
//
// `evaluateSequenceRule` は 3 つに分岐する。**stages を持たないルールに
// 「ステージに一致するか」を当てても意味が無い。**
//
//	stages 型     どれかのステージに一致するか
//	distinct 型   matchesFilter（distinctField の新しい値で真に転じうる）
//	閾値型        matchesFilter（件数が増えて真に転じうる）
//
// ここを stages だけで書くと、閾値型のルールが**発火しなくなる**。
//
// ■ 挙動が 1 点変わる
//
// cooldown 明けの再発火が「次の関連イベント」まで遅れる。従来は cooldown 明け
// 後、**無関係なイベント 1 件でも**条件が真なら再発火していた。関連イベントを
// 待つ方が意味に合っているが、変更ではある。
func (e *SequenceEngine) eventCanMakeRuleTrue(sr *sequenceRule, ev timedEvent) bool {
	if len(sr.stages) == 0 {
		// 閾値型・distinct 型。件数や異なり数は matchesFilter で増える。
		return matchesFilter(sr, ev)
	}
	for i := range sr.stages {
		// **クロージャを作らない。** evaluateStaged は内側ループで
		// `func(v string) bool { ... }` を毎回生成しており、それが割り当ての
		// 出どころになっている。前置きは 1 イベントにつき ルール数×ステージ数
		// 回まわるので、ここで作ると効果を打ち消す。
		if e.stageMatchesEvent(sr, i, ev) {
			return true
		}
	}
	return false
}

// stageMatchesEvent は stageEventField と同じ判定を、クロージャ無しで行う。
// **両者がずれると前置きが検知を落とす**ので、変更するときは必ず両方見ること。
func (e *SequenceEngine) stageMatchesEvent(sr *sequenceRule, stageIdx int, ev timedEvent) bool {
	st := sr.stages[stageIdx]

	evType := st.eventType
	if evType == "" {
		evType = sr.eventTypeFilter
	}
	if evType != "" && !strings.EqualFold(ev.eventType, evType) {
		return false
	}

	field := st.field
	if field == "" {
		field = sr.field
	}
	v, ok := ev.fields[field]
	if !ok {
		return false
	}
	if stageExcluded(st, field, ev) {
		return false
	}
	return stageMatches(st, v)
}

// stageEventField applies the stage's event_type/field (falling back to the
// rule-level event_type/field when the stage does not override them), and
// reports whether match(fieldValue) is true.
func (e *SequenceEngine) stageEventField(sr *sequenceRule, stageIdx int, ev timedEvent, match func(string) bool) bool {
	st := sr.stages[stageIdx]

	evType := st.eventType
	if evType == "" {
		evType = sr.eventTypeFilter
	}
	if evType != "" && !strings.EqualFold(ev.eventType, evType) {
		return false
	}

	field := st.field
	if field == "" {
		field = sr.field
	}
	v, ok := ev.fields[field]
	if !ok {
		return false
	}
	if stageExcluded(st, field, ev) {
		return false
	}
	return match(v)
}

// stageExcluded reports whether the event hits one of the stage's exclude tokens.
//
// The exclusion is checked against excludeField when given, otherwise the stage's
// own field. A rule that excludes on a field the event does not carry keeps the
// event: absence is not evidence, and dropping on a missing field would silently
// disable the stage for every producer that does not populate it.
func stageExcluded(st sequenceStage, stageField string, ev timedEvent) bool {
	if len(st.exclude) == 0 {
		return false
	}
	field := st.excludeField
	if field == "" {
		field = stageField
	}
	v, ok := ev.fields[field]
	if !ok {
		return false
	}
	for _, tok := range st.exclude {
		if tok != "" && strings.Contains(v, tok) {
			return true
		}
	}
	return false
}

// stageCount はこの段階が成り立つのに要る件数（0 以下は 1 として扱う —— 試験が
// sequenceStage を直に組んだときの既定値）。
func stageCount(st sequenceStage) int {
	if st.count < 1 {
		return 1
	}
	return st.count
}

// stageMatches reports whether field value v contains any of the stage's substring
// tokens (case-insensitive; v is already lowercased in the buffer).
func stageMatches(st sequenceStage, v string) bool {
	for _, tok := range st.tokens {
		if tok != "" && strings.Contains(v, tok) {
			return true
		}
	}
	return false
}

// groupKeysForEvent returns the set of buffer keys this event touches.
// One event may satisfy the group_by field of multiple rules.
func (e *SequenceEngine) groupKeysForEvent(te timedEvent) map[string]struct{} {
	seen := make(map[string]struct{})
	for _, sr := range e.rules {
		if gk, ok := e.groupKeyFor(sr, te); ok {
			seen[gk] = struct{}{}
		}
	}
	return seen
}

// groupKeyFor returns the buffer key this event occupies for the rule, and
// whether the event may participate at all.
//
// An event is EXCLUDED when the rule partitions on an explicit field and this
// event carries no value for it. A correlation that says "N failures then a
// success FROM THE SAME SOURCE" asserts nothing if the source is unknown, and
// lumping every such event into one shared bucket manufactures relationships
// between unrelated activity.
//
// This was not theoretical. Migration 338 (`ブルートフォース成功`, group_by
// source_ip) reasoned in its own comment that sudo/su failures land in the ""
// bucket while SSH logins carry a real IP, so the two never mix. That holds only
// where logins are remote. On a workstation the login is local and ALSO has no
// source_ip, so benign typo-then-login sequences collapsed into the "" bucket and
// fired the rule. The 2026-08-04 FP soak measured it at 12,599.96 /1000 hosts/day
// (21 alerts) on the developer and IT-admin profiles.
//
// agent_id is exempt: it is the default partition and is always populated.
func (e *SequenceEngine) groupKeyFor(sr *sequenceRule, te timedEvent) (string, bool) {
	// テナントのルール（段階 2）は、そのテナントのイベントだけを数える。group_by が
	// source_ip などの端末以外の項目だと、同じ値を持つほかのテナントのイベントまで同じ
	// 組に入り、**ほかのテナントの動きでこのテナントのルールが鳴る**（逆にほかの
	// テナントにこのテナントの規則が当たる）。テナントが分からないイベントも入れない。
	if sr.rule.TenantID != "" && !strings.EqualFold(sr.rule.TenantID, te.tenant) {
		return "", false
	}
	// OS を限った規則は、ほかの OS のイベントを数えない。イベント単位の評価
	// （RuleEngine.EvaluateForTenant）は最初から platformMatchesEvent で絞っていたが、
	// 時間窓の規則はここを通らず、**`platform: windows` の規則が Linux の ssh 失敗で
	// 「Windows ログイン失敗の繰り返し」として鳴っていた**（2026-12-02 検証 EC2。
	// 30 日で OS 違いの発火はこの 2 件だけ）。判定は同じ関数を使う —— 端末の OS が
	// 分からないイベントは絞らない（fail-open）、OS を書いていない規則も絞らない。
	if !e.platformOff && !platformMatchesEvent(sr.rule.Platform, te.fields["platform"]) {
		return "", false
	}
	groupField := sr.groupBy
	if groupField == "" || groupField == "agent_id" {
		return sr.rule.ID + "|" + te.agentID, true
	}
	groupVal := te.fields[strings.ToLower(groupField)]
	if strings.TrimSpace(groupVal) == "" {
		return "", false
	}
	return sr.rule.ID + "|" + groupField + "=" + groupVal, true
}

// ─── Parsing ──────────────────────────────────────────────────

// parseSequenceRule attempts to parse a behavioral rule as a sequence rule.
// Returns an error if the rule does not contain window+threshold directives.
func parseSequenceRule(r *DetectionRule) (*sequenceRule, error) {
	directives := parseDirectives(r.Content)

	windowStr, hasWindow := directives["window"]
	thresholdStr, hasThreshold := directives["threshold"]
	stagesStr, hasStages := directives["stages"]

	// A rule needs a window plus either a threshold (count rule) or stages (kill chain).
	if !hasWindow || (!hasThreshold && !hasStages) {
		return nil, errNotSequenceRule
	}

	window, err := parseDuration(windowStr)
	if err != nil {
		return nil, fmt.Errorf("invalid window '%s': %w", windowStr, err)
	}

	// Parse stages first so a staged rule can default its threshold to the stage count.
	stages, err := parseStages(directives, stagesStr, hasStages)
	if err != nil {
		return nil, err
	}

	threshold := len(stages) // staged default; overridden below if an explicit threshold is set
	if hasThreshold {
		threshold, err = strconv.Atoi(strings.TrimSpace(thresholdStr))
		if err != nil || threshold < 1 {
			return nil, fmt.Errorf("invalid threshold '%s'", thresholdStr)
		}
	}
	// `stages:` was given, so this rule is a kill chain and needs at least two
	// of them. Checking len(stages) alone let a malformed one through:
	// `stages: process_created` parses to zero stages, which is neither > 0 nor
	// < 2, so the guard did not fire — and with no explicit threshold the rule
	// then took threshold = len(stages) = 0 and matched on the first event it
	// saw. A typo turned a kill-chain rule into an alert on every process
	// creation.
	if hasStages && len(stages) < 2 {
		return nil, fmt.Errorf("staged rule needs at least 2 stages, parsed %d from %q",
			len(stages), stagesStr)
	}
	// There is deliberately no separate `threshold < 1` floor here. With the
	// two branches above it would be unreachable — an explicit threshold is
	// rejected by `threshold < 1` where it is parsed, and a staged rule cannot
	// reach this point with fewer than two stages — and an unreachable guard is
	// indistinguishable from a deleted one. TestNoLoadedRuleMatchesBeforeAnyEvent
	// asserts the property directly instead, over the loaded rules.

	internalDstOnly, err := parseDstScope(directives["dst_scope"])
	if err != nil {
		return nil, err
	}

	sr := &sequenceRule{
		rule:                r,
		window:              window,
		threshold:           threshold,
		eventTypeFilter:     strings.TrimSpace(directives["event_type"]),
		field:               strings.ToLower(strings.TrimSpace(directives["field"])),
		value:               strings.ToLower(strings.TrimSpace(directives["value"])),
		valueAny:            parseValueAny(directives["value_any"]),
		groupBy:             strings.TrimSpace(directives["group_by"]),
		distinct:            strings.TrimSpace(directives["distinct"]) == "true",
		distinctField:       strings.ToLower(strings.TrimSpace(directives["distinct_field"])),
		stages:              stages,
		ordered:             strings.TrimSpace(directives["ordered"]) == "true",
		excludeParentImages: parseExcludeParentImages(r.Name, directives["exclude_parent_image"]),
		internalDstOnly:     internalDstOnly,
	}
	if sr.groupBy == "" {
		sr.groupBy = "agent_id"
	}
	if cdStr, ok := directives["cooldown"]; ok && cdStr != "" {
		// Explicit cooldown (including "cooldown: 0" to allow re-fires).
		if cd, err := parseDuration(cdStr); err == nil {
			sr.cooldown = cd
		}
	} else {
		// No explicit cooldown: apply a sane default so a single incident does
		// not re-fire on every subsequent qualifying event (alert fatigue). A
		// discovery burst of 8 commands previously emitted ~15 alerts; with the
		// default a group fires at most once per defaultSequenceCooldown.
		// Authors can opt out with an explicit "cooldown: 0".
		sr.cooldown = defaultSequenceCooldown
	}
	return sr, nil
}

// defaultSequenceCooldown is the minimum interval between successive fires of
// the same sequence rule for the same group key when the rule does not specify
// an explicit cooldown. Prevents one ongoing incident (a discovery burst, an
// active brute-force, a port scan) from flooding the alert stream.
const defaultSequenceCooldown = 5 * time.Minute

// parseDirectives extracts key:value pairs from rule content, ignoring
// lines that are blank or start with '#'.
func parseDirectives(content string) map[string]string {
	out := make(map[string]string)
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rawKey, rawVal, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(rawKey))
		val := strings.TrimSpace(rawVal)
		out[key] = val
	}
	return out
}

// parseDuration parses "30s", "5m", "1h" etc.
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	return time.ParseDuration(s)
}

// parseStages reads stage_1, stage_2, … directives into ordered stages. The "stages"
// directive gives the count; absent or unparsable count falls back to scanning for
// consecutive stage_N keys starting at 1. Each stage value is a value_any-style
// comma list of lowercased substring tokens.
func parseStages(directives map[string]string, stagesStr string, hasStages bool) ([]sequenceStage, error) {
	if !hasStages {
		return nil, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(stagesStr))
	if err != nil || n < 1 {
		// Fall back to counting consecutive stage_N keys.
		for n = 1; ; n++ {
			if _, ok := directives[fmt.Sprintf("stage_%d", n)]; !ok {
				n--
				break
			}
		}
	}
	var stages []sequenceStage
	for i := 1; i <= n; i++ {
		tokens := parseValueAny(directives[fmt.Sprintf("stage_%d", i)])
		if len(tokens) == 0 {
			continue // skip empty/missing stage
		}
		// stage_N_count（既定 1）。読めない値は黙って 1 にしない —— 「6 回」のつもりで
		// 書いたルールが 1 回で鳴るのは、この欄が読まれていなかったときと同じ誤りになる。
		// ルールごと解釈できないものとして数える（LoadRules の malformed）。
		count := 1
		if raw, ok := directives[fmt.Sprintf("stage_%d_count", i)]; ok {
			c, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil || c < 1 {
				return nil, fmt.Errorf("invalid stage_%d_count '%s'", i, raw)
			}
			count = c
		}
		stages = append(stages, sequenceStage{
			tokens: tokens,
			// Optional per-stage overrides so one kill chain can cross event
			// types that populate different fields (stage_N_event_type /
			// stage_N_field); empty falls back to the rule-level event_type/field.
			eventType: strings.TrimSpace(directives[fmt.Sprintf("stage_%d_event_type", i)]),
			field:     strings.ToLower(strings.TrimSpace(directives[fmt.Sprintf("stage_%d_field", i)])),
			// stage_N_exclude / stage_N_exclude_field drop events that match the
			// stage but cannot be what the rule is after (see sequenceStage).
			exclude:      parseValueAny(directives[fmt.Sprintf("stage_%d_exclude", i)]),
			excludeField: strings.ToLower(strings.TrimSpace(directives[fmt.Sprintf("stage_%d_exclude_field", i)])),
			count:        count,
		})
	}
	return stages, nil
}

// parseValueAny splits a comma-separated "value_any" directive into a slice of
// lowercased, trimmed values. Blank entries are dropped; returns nil if empty.
func parseValueAny(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		v := strings.ToLower(strings.TrimSpace(part))
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// ─── Helpers ──────────────────────────────────────────────────

func matchesFilter(sr *sequenceRule, ev timedEvent) bool {
	if sr.eventTypeFilter != "" && !strings.EqualFold(ev.eventType, sr.eventTypeFilter) {
		return false
	}
	if len(sr.excludeParentImages) > 0 && beaconImageExcluded(eventParentImage(ev), sr.excludeParentImages) {
		return false
	}
	if sr.internalDstOnly && !internalDestination(eventDstIP(ev)) {
		return false
	}
	// Value matching: when a field is configured, the event must satisfy at
	// least one of the configured value constraints (value OR any value_any
	// entry). OR semantics maximize detection coverage when both are set.
	if sr.field != "" && (sr.value != "" || len(sr.valueAny) > 0) {
		v, ok := ev.fields[sr.field]
		if !ok {
			return false
		}
		if !valueMatches(sr, v) {
			return false
		}
	}
	return true
}

// valueMatches reports whether field value v satisfies the rule's value
// constraints: it contains sr.value, or it matches any entry of sr.valueAny.
//
// value_any entries are matched two ways depending on their shape:
//   - entries beginning with "." (e.g. ".locked", ".encrypted") are treated as
//     suffix/extension tokens and matched by SUBSTRING (a file "x.locked"
//     contains ".locked"). The ransomware file-extension rule relies on this.
//   - entries containing whitespace (e.g. "btrfs subvolume delete", "rm -rf
//     /var/backups") are command-line PHRASES, not process names, and are also
//     matched by SUBSTRING. A basename can never contain a space, so the exact
//     match below could not match them under any input — a rule author who
//     wrote a phrase got a rule that loaded, showed as enabled, and was
//     incapable of ever firing. The Linux recovery-inhibition rule (migration
//     445) is the first to use this shape; before the fix it silently detected
//     nothing. Use `stage_N:` if you need phrases in a multi-stage kill chain —
//     those were substring-matched all along, which is why the Windows
//     equivalent worked and this did not.
//   - all other entries (command/process names) are matched by EXACT basename
//     (path stripped, a trailing ".exe" removed). This lets terse Linux command
//     names (ps, id, ss, ip) be listed without "ss" wrongly matching "sshd",
//     while Windows "tasklist" still matches a "tasklist.exe" image.
func valueMatches(sr *sequenceRule, v string) bool {
	if sr.value != "" && strings.Contains(v, sr.value) {
		return true
	}
	if len(sr.valueAny) == 0 {
		return false
	}
	lv := strings.ToLower(v)
	base := procBasename(v)
	for _, want := range sr.valueAny {
		w := strings.ToLower(strings.TrimSpace(want))
		if strings.HasPrefix(w, ".") || strings.ContainsAny(w, " \t") {
			if strings.Contains(lv, w) {
				return true
			}
		} else if base == procBasename(w) {
			return true
		}
	}
	return false
}

// procBasename lowercases s and reduces it to the executable basename with a
// single trailing ".exe" removed, so "C:\\Windows\\System32\\tasklist.exe",
// "tasklist.exe" and "tasklist" all normalize to "tasklist".
func procBasename(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSuffix(s, ".exe")
}

func flattenToStrings(evt map[string]any) map[string]string {
	out := make(map[string]string, len(evt))
	for k, v := range evt {
		out[strings.ToLower(k)] = strings.ToLower(fmt.Sprintf("%v", v))
	}
	return out
}

// sequenceLateGrace は、群の最新より古い時刻で遅れて届いたイベントのために、
// 窓より余分に残しておく幅。取り込みは束を時刻順に並べずに流し、端末をまたぐ群
// （group_by: source_ip など）は別々のレーンから届くので、数秒〜数十秒の前後は普通に起きる。
// これより遅れて届いた 1 件は、窓の材料が既に刈られていて取りこぼしうる（鳴りすぎはしない）。
const sequenceLateGrace = 2 * time.Minute

// insertByTime は te を時刻順の位置に入れる。届く順はほぼ時刻順なので、普段は
// 末尾に足すだけ（後ろから探す）。等しい時刻は届いた順を保つ。
func insertByTime(buf []timedEvent, te timedEvent) []timedEvent {
	i := len(buf)
	for i > 0 && buf[i-1].ts.After(te.ts) {
		i--
	}
	buf = append(buf, timedEvent{})
	copy(buf[i+1:], buf[i:])
	buf[i] = te
	return buf
}

func pruneOlderThan(buf []timedEvent, cutoff time.Time) []timedEvent {
	for len(buf) > 0 && buf[0].ts.Before(cutoff) {
		buf = buf[1:]
	}
	return buf
}

// ─── 親の実行ファイルで外す（exclude_parent_image） ───────────────────
//
// 2026-11-12 に検証EC2 で実測: 探索コマンドのバースト検知（rulepacks/core.json）が
// 検証サーバ自身で 7 日に 151 件鳴っていた。窓の中身を数えると、AWS SSM の常駐処理が
// 24 時間に `ps` を 2,832 回（親 = amazon-ssm-agent）、`hostname` を 576 回
// （親 = ssm-agent-worker）起動していて、**どの 10 分窓にも 2 種類が常に入っていた**。
// 閾値 5 種類のうち 2 つを常駐処理が埋めるので、運用で 3 種類打てば鳴る。
//
// ★外すのは**常駐処理そのものが直接起動したもの**だけ。SSM で送られたコマンド
// （ssm-document-worker / ssm-session-worker → sh → コマンド）は親が sh なので
// ここには当たらず、これまでどおり数える —— 攻撃者も SSM を横展開に使う。
// ★プロセス名では外さない（comm は書き換えられる）。親のフルパスで外す。
// 親のパスが無いイベントは外さない（判定できないものを安全側と読まない）。

// parseExcludeParentImages はカンマ区切りのパターンを読む。フルパスでない項目は
// 警告して無視する（名前だけの指定はプロセス名で外すのと同じ穴になる）。
// SequenceEngine は値を小文字にして持つので、パターンも小文字に揃える。
func parseExcludeParentImages(ruleName, raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		p, err := excludeParentImagePattern(item)
		if err != nil {
			slog.Warn("exclude_parent_image の項目を無視します",
				"rule", ruleName, "value", strings.TrimSpace(item), "error", err)
		} else if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// excludeParentImagePattern は 1 項目を検める。空の項目（末尾のカンマなど）は
// ("", nil)。使えない項目は理由を error で返す（呼び手が警告に出す）。
func excludeParentImagePattern(item string) (string, error) {
	s := strings.TrimSpace(item)
	if s == "" {
		return "", nil
	}
	if !isAbsImagePattern(s) {
		return "", errors.New("フルパスで指定してください（名前だけの指定はプロセス名で外すのと同じ穴になる）")
	}
	s = strings.ToLower(s)
	if _, err := path.Match(normalizeImagePath(s), ""); err != nil {
		return "", fmt.Errorf("パターンを解釈できません: %w", err)
	}
	return s, nil
}

// eventParentImage はイベントから親の実行ファイルのフルパスを取り出す
// （キーは flattenToStrings で小文字。ingestion は parent_image で書き、
// Sigma の別名層が ParentImage を足す）。
func eventParentImage(ev timedEvent) string {
	for _, k := range []string{"parent_image", "parentimage", "parent_image_path", "parentimagepath"} {
		if v := ev.fields[k]; v != "" {
			return v
		}
	}
	return ""
}
