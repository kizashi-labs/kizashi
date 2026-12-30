// Package detection — SigmaEvaluator parses and evaluates Sigma detection rules
// expressed as YAML against flat event maps.
//
// This implementation provides a lightweight, self-contained Sigma evaluator
// that supports the most common field modifiers and condition operators used in
// community Sigma rules without pulling in heavy external dependencies beyond
// gopkg.in/yaml.v3 (already a transitive dependency of sigma-go).
package detection

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	detectionrules "github.com/edr-platform/server/internal/detection/rules"
	"github.com/edr-platform/server/internal/metrics"
)

// ─── Sigma Rule Types ────────────────────────────────────────

// SigmaRule represents a parsed Sigma rule.
type SigmaRule struct {
	Title          string
	Description    string
	Status         string
	Level          string // informational, low, medium, high, critical
	Tags           []string
	LogSource      SigmaLogSource
	Detection      SigmaDetection
	FalsePositives []string

	// DBSeverity is the `rules.severity` column for a rule loaded from the
	// database, or 0 for a builtin. It exists so the API path reports the SAME
	// severity the detection engine reports for the same rule.
	//
	// Without it the two engines disagree: the detection engine uses the column
	// (4 for "Suspicious chmod of Executable in /tmp"), while the API derived one
	// from the Sigma `level` (low -> 3). Deduplication keys on
	// (title, severity, source, agent), so a severity mismatch alone is enough to
	// stop the same finding from being recognised as one — measured at 55
	// unmerged duplicates per 1.67 benign host-days.
	DBSeverity int

	// DBRuleID is the `rules.id` for a rule loaded from the database, or "" for a
	// builtin (which has no row and therefore no id).
	//
	// **Without it every api-side Sigma alert is stored with rule_id NULL**, and
	// two things that join alerts to rules stop working — silently, because a
	// missing join looks exactly like "this rule never fired":
	//
	//   CurateService.InertRules  → counts a rule that fired 631 times in 7 days
	//                               as inert (実測 2026-09-15, 検証EC2)
	//   CurateService.MonitorFP   → **can never quarantine anything**, so the
	//                               curate loop advances with no brake
	//
	// 実測 (2026-09-15): 直近 7 日の `[Sigma]` アラート 4,771 件がすべて
	// rule_id NULL で、うち 2,317 件は `rules` に同名の行がある。
	// DBSeverity は通したのに、**行を指す id だけが通っていなかった。**
	DBRuleID string

	// Platform is the `rules.platform` column for a rule loaded from the
	// database; nil for a builtin, which carries no such column. A builtin is
	// still OS-scoped — EvaluateEvent falls back to LogSource.Product for it —
	// so nil here means "no column", NOT "ungated".
	//
	// It exists because DB Sigma rules moved to this engine. server-detect gated
	// them on this column — that is what stopped a macOS-only rule from matching
	// Linux telemetry — and this pipeline has never had any platform scoping at
	// all. Evaluating them here without the column would silently drop the gate:
	// measured on a benign Linux/Windows fleet, "macOS Ingress Tool Transfer via
	// curl/osascript" fired 8 times on dev-machine hosts. (That rule is a
	// builtin, and went on to fire 7,017 more times before the builtin fallback
	// existed.)
	Platform []string

	// TenantID は rules.tenant_id（段階 2。docs/design/テナントごとの検知ルールとIOC設計.md）。
	// "" は共有のルールで、全テナントの端末に当てる。値があれば、そのテナントの端末にだけ
	// 当てる（EvaluateEventForTenant）。ビルトインは常に ""。
	TenantID string
}

// SigmaLogSource describes the log source for a Sigma rule.
type SigmaLogSource struct {
	Product  string
	Category string
	Service  string
}

// SigmaDetection holds the raw detection block from a Sigma rule.
type SigmaDetection struct {
	Selections map[string]interface{} // named selections
	Condition  string
	Timeframe  string
}

// SigmaMatch represents a rule match result.
type SigmaMatch struct {
	RuleTitle     string
	Level         string
	Tags          []string
	MatchedFields map[string]interface{}

	// Severity carries the DB rule's declared severity (0 for builtins, which
	// have none and keep the level-derived value). See SigmaRule.DBSeverity.
	Severity int

	// RuleID is the `rules.id` this match came from, or "" for a builtin.
	// It becomes `alerts.rule_id`. See SigmaRule.DBRuleID for what breaks
	// when it is empty for a DB rule.
	RuleID string
}

// ─── Compiled Rule ───────────────────────────────────────────

// CompiledSigmaRule holds a parsed rule and its compiled evaluator function.
type CompiledSigmaRule struct {
	Rule     *SigmaRule
	Evaluate func(event map[string]interface{}) bool
}

// ─── Evaluator ───────────────────────────────────────────────

// SigmaEvaluator evaluates events against a set of compiled Sigma rules.
type SigmaEvaluator struct {
	mu    sync.RWMutex
	rules []*CompiledSigmaRule
	// tenantRules はテナントのルールの数。0 なら呼び手は端末のテナントを引かなくてよい。
	tenantRules int
}

// NewSigmaEvaluator creates an empty SigmaEvaluator.
func NewSigmaEvaluator() *SigmaEvaluator {
	return &SigmaEvaluator{}
}

// LoadRule parses a Sigma YAML string and compiles it into the evaluator.
func (e *SigmaEvaluator) LoadRule(yamlContent string) error {
	rule, err := parseSigmaYAML(yamlContent)
	if err != nil {
		return fmt.Errorf("parse sigma rule: %w", err)
	}

	evaluateFn, err := compileSigmaCondition(rule)
	if err != nil {
		return fmt.Errorf("compile sigma condition '%s': %w", rule.Title, err)
	}

	compiled := &CompiledSigmaRule{
		Rule:     rule,
		Evaluate: evaluateFn,
	}

	e.mu.Lock()
	e.rules = append(e.rules, compiled)
	e.mu.Unlock()

	return nil
}

// EvaluateEvent checks an event map against all loaded rules.
// Returns all matches (may be empty but never nil).
func (e *SigmaEvaluator) EvaluateEvent(event map[string]interface{}) []SigmaMatch {
	return e.EvaluateEventForTenant(event, "")
}

// HasTenantRules はテナントのルールが 1 本でも読み込まれているかを返す。
func (e *SigmaEvaluator) HasTenantRules() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.tenantRules > 0
}

// EvaluateEventForTenant は共有のルールと、tenant のルールだけを当てる（段階 2）。
// tenant が "" なら共有のルールだけ（端末のテナントが分からないときに、ほかの
// テナントのルールを当てないため）。
func (e *SigmaEvaluator) EvaluateEventForTenant(event map[string]interface{}, tenant string) []SigmaMatch {
	e.mu.RLock()
	rules := e.rules
	e.mu.RUnlock()

	// カテゴリの関門で見る種別。プロセスの終了は process_termination になり、
	// process_creation のルールは関門で落ちる（detectionrules.SigmaEventType の注記。台帳 P4-14）。
	eventType := detectionrules.SigmaEventType(event)
	eventPlatform, _ := event["platform"].(string)

	var matches []SigmaMatch
	for _, cr := range rules {
		if cr.Rule.TenantID != "" && cr.Rule.TenantID != tenant {
			continue
		}
		// Platform scoping. DB-loaded rules carry the `rules.platform` column;
		// builtins carry no column, so their OS scoping is taken from
		// logsource.product instead.
		//
		// This is NOT a new restriction for DB rules: server-detect has applied
		// exactly this gate to exactly these rules for as long as they have
		// existed there. It moved with them. Reusing rules.PlatformMatchesEvent
		// rather than copying the spelling table keeps both engines on the one set
		// of contract tests (darwin≡macos, unknown OS fail-open, unlabelled rule
		// ungated).
		//
		// For builtins it IS new, and it is a false-positive fix rather than a
		// property restoration. Measured on the live fleet over 30 days: of 9,343
		// builtin Sigma alerts, 7,022 (75%) came from a rule firing on an OS its
		// own logsource.product excludes — 7,017 of them "macOS Ingress Tool
		// Transfer via curl/osascript" matching `curl -o` on a Linux host, where
		// the fleet has no macOS agent at all.
		//
		// Enabling it was gated on auditing every builtin, because the gate is
		// silent when it is wrong: a rule whose CONTENT is cross-platform but
		// whose LABEL names one OS would simply stop detecting. All 269
		// product-labelled builtins were checked for that contradiction and the 5
		// genuinely mislabelled ones had their `product:` removed (see the
		// cross-platform notes in sigma_builtins.go) rather than being left to be
		// gated away.
		//
		// Scope: this reads logsource.PRODUCT only. logsource.category stays in
		// shadow mode below — that is P4-9, a separate and much wider question,
		// and is deliberately still not enforced.
		gatePlatforms := cr.Rule.Platform
		if len(gatePlatforms) == 0 {
			// Only an OS-valued product gates. Sigma also uses this field for
			// non-OS products ("apache", "zeek"), which canonicalize to "" — those
			// must fail open, not gate every event away.
			if p := detectionrules.CanonPlatform(cr.Rule.LogSource.Product); p != "" {
				gatePlatforms = []string{p}
			}
		}
		if len(gatePlatforms) > 0 &&
			!detectionrules.PlatformMatchesEvent(gatePlatforms, eventPlatform) {
			metrics.RulesPlatformGated.WithLabelValues(detectionrules.CanonPlatform(eventPlatform)).Inc()
			continue
		}
		if cr.Evaluate(event) {
			// logsource.category check (P4-9). **This filters in production.**
			//
			// It used to be shadow-only, and this comment used to say so. The
			// gate shipped enabled by default in #996 (2026-09-04) through
			// docker-compose.yml's `${EDR_SIGMA_CATEGORY_GATE:-1}`; since
			// 2026-12-05 the Go default is on as well, so deployments that do
			// not go through the root compose (deploy/docker-compose.prod.yml,
			// Helm) enforce too. Only an explicit `=0` turns it back to shadow.
			// See sigma_category.go for the mapping and rationale.
			if !categoryCompatible(eventType, cr.Rule.LogSource.Category) {
				metrics.SigmaCategoryMismatch.WithLabelValues(cr.Rule.Title).Inc()

				// **肯定条件を持たないルールは、ゲートの設定に関わらず弾きます。**
				//
				// ここが全面ゲートと別になっているのは歴史的な理由です。以前は
				// カテゴリゲート全体が shadow で、全件監査が済むまで動かせません
				// でした（このコメントもそう書いてありました）。監査は #970 で
				// 済み（ビルトイン 303 / DB ルール 2,297）、#996 で既定 ON に
				// なっています。**この分岐が残っているのは、ゲートを `=0` で
				// 戻したときでもこの形だけは弾き続けるため**です。
				//
				// 「否定条件しか無いルールが、その場を持たないイベントに
				// 当たる」形は、ゲートの可否と独立に判断できます。**落ちる検知が
				// ありません** —— 同じルールは本来のカテゴリのイベントに対して
				// 従来どおり評価され、ここで消えるのは「Image が無いイベントで
				// 除外が空振りした結果」だけです。
				//
				// 実測 (2026-09-02): 24h のアラート 3,687 件のうち 1,070 件
				// （約 29%）がこの形の 6 ルール由来でした。
				if isNegativeOnlyCondition(cr.Rule.Detection.Condition) {
					metrics.SigmaNegativeOnlyGated.WithLabelValues(cr.Rule.Title, eventType).Inc()
					slog.Debug("sigma: 肯定条件の無いルールを、対象外のイベント種別で弾きました",
						"rule", cr.Rule.Title, "rule_category", cr.Rule.LogSource.Category, "event_type", eventType)
					continue
				}

				// **全面ゲート（P4-9）。既定は ON（Go も compose も）。**
				//
				// 2026-12-05 までは Go の既定が OFF で、ON は docker-compose.yml の
				// `${EDR_SIGMA_CATEGORY_GATE:-1}` だけが作っていました（#996）。
				// compose を経由しない配備は黙って shadow だったので、検証 EC2 の
				// 3 か月分の実測（捨てた一致に真陽性 0。台帳 P4-9）を根拠に Go の
				// 既定も反転させました（TestCategoryGateDefaultsOn）。戻すには
				// 明示的に `EDR_SIGMA_CATEGORY_GATE=0` を置きます。
				//
				// 有効時は、宣言カテゴリと両立しないイベントに当たった一致を
				// 捨てる。ビルトイン 303 件 / DB ルール 2,297 件の全件監査に
				// 基づく（#970）。対応表の漏れ 25 件はそこで解消済みで、
				// 追随を強制する検査 2 本が CI で走る。
				//
				// 実測 (検証EC2, 2026-09-02): 不一致は 4 ルールのみで、すべて
				// process_creation が image_load に当たっている。image_load に
				// 親プロセス情報は存在しないので「異常な親」は判定できない。
				// process イベント側の svchost.exe は 24h で 31 件・親は全て
				// services.exe（ルール自身の除外リストに載っている）＝正当な
				// 発火は 0 件。捨てて失うものは無い。
				if categoryGateEnabled() {
					metrics.SigmaCategoryGated.WithLabelValues(cr.Rule.Title, eventType).Inc()
					slog.Debug("sigma: カテゴリの合わないイベントでの一致を捨てました",
						"rule", cr.Rule.Title, "rule_category", cr.Rule.LogSource.Category, "event_type", eventType)
					continue
				}

				slog.Warn("sigma: rule matched an event outside its logsource.category (shadow mode, not filtered)",
					"rule", cr.Rule.Title, "rule_category", cr.Rule.LogSource.Category, "event_type", eventType)
			}
			matches = append(matches, SigmaMatch{
				RuleTitle:     cr.Rule.Title,
				Level:         cr.Rule.Level,
				Tags:          cr.Rule.Tags,
				MatchedFields: event,
				Severity:      cr.Rule.DBSeverity,
				RuleID:        cr.Rule.DBRuleID,
			})
		}
	}
	return matches
}

// LoadRulesFromDB loads all active Sigma rules from the database.
// pool must be a *pgxpool.Pool; typed as interface{} to avoid a hard import
// dependency at the package API boundary — callers that have the pool should
// pass it directly; the function performs a type assertion internally.
func (e *SigmaEvaluator) LoadRulesFromDB(pool interface{}) error {
	// Import pgxpool via type assertion to keep this file dependency-light.
	// The actual DB interaction is delegated to a helper that does the assertion.
	return loadSigmaRulesFromPool(e, pool)
}

// RuleCount returns the number of compiled rules currently loaded.
func (e *SigmaEvaluator) RuleCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

// ClearRules removes all compiled rules, allowing a fresh reload.
func (e *SigmaEvaluator) ClearRules() {
	e.mu.Lock()
	e.rules = nil
	e.tenantRules = 0
	e.mu.Unlock()
}

// ReloadFromDB atomically replaces all rules (builtins + the `rules` table).
// Safe to call concurrently with EvaluateEvent.
//
// **別の評価器に組んでから差し替える。** 以前は ClearRules → 読み直しの順で、読み直しの
// 数百ミリ秒のあいだ評価器が空（その間のイベントはどのルールにも当たらない）、DB が
// 読めなければ空のまま、だった。いまは rules.invalidate のたびに呼ぶ（段階 2。
// テナントの管理者が書いたルールをすぐ効かせる）ので、空の瞬間を作らない。DB が
// 読めなければ今のルールを残してエラーを返す。
func (e *SigmaEvaluator) ReloadFromDB(pool interface{}) error {
	fresh := NewSigmaEvaluator()
	LoadBuiltinRules(fresh)
	if err := loadSigmaRulesFromPool(fresh, pool); err != nil {
		return err
	}
	fresh.mu.RLock()
	rules, tenantRules := fresh.rules, fresh.tenantRules
	fresh.mu.RUnlock()
	e.mu.Lock()
	e.rules, e.tenantRules = rules, tenantRules
	e.mu.Unlock()
	return nil
}

// ─── YAML Parsing ────────────────────────────────────────────

// sigmaYAMLDoc is used for raw YAML decoding before mapping to SigmaRule.
type sigmaYAMLDoc struct {
	Title          string                 `yaml:"title"`
	Description    string                 `yaml:"description"`
	Status         string                 `yaml:"status"`
	Level          string                 `yaml:"level"`
	Tags           []string               `yaml:"tags"`
	FalsePositives interface{}            `yaml:"falsepositives"`
	LogSource      map[string]string      `yaml:"logsource"`
	Detection      map[string]interface{} `yaml:"detection"`
}

func parseSigmaYAML(content string) (*SigmaRule, error) {
	var doc sigmaYAMLDoc
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return nil, err
	}

	rule := &SigmaRule{
		Title:       doc.Title,
		Description: doc.Description,
		Status:      doc.Status,
		Level:       strings.ToLower(doc.Level),
		Tags:        doc.Tags,
		LogSource: SigmaLogSource{
			Product:  doc.LogSource["product"],
			Category: doc.LogSource["category"],
			Service:  doc.LogSource["service"],
		},
	}

	// Parse false positives (string or list)
	switch v := doc.FalsePositives.(type) {
	case string:
		rule.FalsePositives = []string{v}
	case []interface{}:
		for _, fp := range v {
			if s, ok := fp.(string); ok {
				rule.FalsePositives = append(rule.FalsePositives, s)
			}
		}
	}

	// Parse detection block
	detection := SigmaDetection{
		Selections: make(map[string]interface{}),
	}
	for key, val := range doc.Detection {
		switch key {
		case "condition":
			if s, ok := val.(string); ok {
				detection.Condition = s
			}
		case "timeframe":
			if s, ok := val.(string); ok {
				detection.Timeframe = s
			}
		default:
			detection.Selections[key] = val
		}
	}
	rule.Detection = detection

	if rule.Title == "" {
		return nil, fmt.Errorf("sigma rule missing title")
	}
	if detection.Condition == "" {
		return nil, fmt.Errorf("sigma rule '%s' missing condition", rule.Title)
	}

	return rule, nil
}

// ─── Condition Compilation ───────────────────────────────────

// compileSigmaCondition turns a SigmaRule's detection block into a Go function.
func compileSigmaCondition(rule *SigmaRule) (func(map[string]interface{}) bool, error) {
	// Pre-compile each named selection into a matcher function.
	selFuncs := make(map[string]func(map[string]interface{}) bool, len(rule.Detection.Selections))
	for name, rawSel := range rule.Detection.Selections {
		fn, err := compileSelection(name, rawSel)
		if err != nil {
			return nil, fmt.Errorf("selection '%s': %w", name, err)
		}
		selFuncs[name] = fn
	}

	condition := strings.TrimSpace(rule.Detection.Condition)
	evalFn, err := compileConditionExpr(condition, selFuncs, rule.Title)
	if err != nil {
		return nil, err
	}
	return evalFn, nil
}

// compileSelection compiles a single selection block into a matcher.
// A selection can be a map (field: value(s)) or a list of maps (OR of maps).
func compileSelection(name string, raw interface{}) (func(map[string]interface{}) bool, error) {
	switch v := raw.(type) {
	case map[string]interface{}:
		return compileFieldMap(v)
	case []interface{}:
		// List of maps — any map must match (OR logic at top level)
		var subFns []func(map[string]interface{}) bool
		for _, item := range v {
			m, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			fn, err := compileFieldMap(m)
			if err != nil {
				return nil, err
			}
			subFns = append(subFns, fn)
		}
		return func(event map[string]interface{}) bool {
			for _, fn := range subFns {
				if fn(event) {
					return true
				}
			}
			return false
		}, nil
	default:
		return func(_ map[string]interface{}) bool { return false }, nil
	}
}

// compileFieldMap compiles a map of "field|modifier: value(s)" pairs.
// All pairs must match (AND logic within a selection map).
func compileFieldMap(m map[string]interface{}) (func(map[string]interface{}) bool, error) {
	type fieldCheck struct {
		field    string
		modifier string
		// matchFn is nil when the rule wrote only `null` for this field: then
		// the check is satisfied by absence alone.
		matchFn func(eventVal interface{}) bool
		// nullOK: the rule listed `null` among the values (`Field: null` or
		// `Field: [null, ...]`). Sigma reads that as "the field is absent".
		nullOK bool
	}

	var checks []fieldCheck

	for key, val := range m {
		field, modifier := parseFieldKey(key)
		rest, nullOK := splitSigmaNull(val)
		chk := fieldCheck{field: field, modifier: modifier, nullOK: nullOK}
		if rest != nil {
			matchFn, err := buildMatchFn(modifier, rest)
			if err != nil {
				return nil, fmt.Errorf("field '%s': %w", key, err)
			}
			chk.matchFn = matchFn
		}
		checks = append(checks, chk)
	}

	return func(event map[string]interface{}) bool {
		for _, chk := range checks {
			eventVal, exists := event[chk.field]
			if !exists {
				// Try case-insensitive field lookup
				eventVal, exists = findFieldCaseInsensitive(event, chk.field)
			}
			if !exists || eventVal == nil {
				if chk.nullOK {
					continue
				}
				return false
			}
			if chk.matchFn == nil || !chk.matchFn(eventVal) {
				return false
			}
		}
		return true
	}, nil
}

// splitSigmaNull separates Sigma's `null` from the other values of a field.
//
// In Sigma, `Field: null` means "the field is absent" (pySigma turns it into
// `Field IS NULL` / `NOT _exists_`). This evaluator used to stringify null to
// "" and then (a) refuse the check outright when the field was absent and
// (b) match *any* present value, because the no-modifier comparison is a
// substring test and every string contains "". Both are the opposite of the
// rule's intent, and the first one is how SigmaHQ's `filter_*_null` filters
// stopped excluding anything: `LOLBIN Execution From Abnormal Drive` excludes
// events without `CurrentDirectory` that way, our process events never carry
// that field, and the rule fired on system rundll32 (176 alerts in 30 days
// on the verify EC2; the 3 traced were system32 rundll32.exe
// launched by svchost; debt ledger P4-38).
//
// rest is nil when nothing but null was listed.
func splitSigmaNull(val interface{}) (rest interface{}, nullOK bool) {
	switch v := val.(type) {
	case nil:
		return nil, true
	case []interface{}:
		kept := make([]interface{}, 0, len(v))
		for _, item := range v {
			if item == nil {
				nullOK = true
				continue
			}
			kept = append(kept, item)
		}
		if !nullOK {
			return val, false
		}
		if len(kept) == 0 {
			return nil, true
		}
		return kept, true
	default:
		return val, false
	}
}

// parseFieldKey splits "FieldName|modifier" into (field, modifier).
func parseFieldKey(key string) (field, modifier string) {
	parts := strings.SplitN(key, "|", 2)
	if len(parts) == 2 {
		return parts[0], strings.ToLower(parts[1])
	}
	return key, ""
}

// findFieldCaseInsensitive does a case-insensitive field name lookup.
func findFieldCaseInsensitive(event map[string]interface{}, field string) (interface{}, bool) {
	lower := strings.ToLower(field)
	for k, v := range event {
		if strings.ToLower(k) == lower {
			return v, true
		}
	}
	return nil, false
}

// buildMatchFn creates a value-matching function for the given modifier and pattern.
func buildMatchFn(modifier string, pattern interface{}) (func(interface{}) bool, error) {
	// Normalise pattern to a slice of strings for uniform handling.
	patterns, requireAll := normalisePatterns(modifier, pattern)

	// Value-transform / typed modifiers. Handled before the string-comparison
	// switch below because they change what "match" means (an IP inside a CIDR,
	// a number over a threshold, or the base64/dash-normalised form of the
	// pattern). Previously every one of these fell through to the equality
	// default and silently never matched, so whole rule shapes were inert.
	toks := modifierTokens(modifier)

	if hasToken(toks, "cidr") {
		return buildCIDRMatch(patterns), nil
	}
	for _, op := range []string{"gte", "lte", "gt", "lt"} {
		if hasToken(toks, op) {
			// A threshold the rule author wrote as text — `|gt: ninety` — used
			// to be skipped inside the matcher with `continue`, so the
			// comparison could never be true and the rule was inert. Rejecting
			// it here makes LoadRule fail, which the builtin and DB loaders now
			// report by name. "This rule cannot fire" is worth a load error;
			// it is not worth a rule that quietly never fires.
			if err := requireNumericThresholds(op, patterns); err != nil {
				return nil, err
			}
			return buildNumericMatch(op, patterns), nil
		}
	}
	if hasToken(toks, "base64offset") || hasToken(toks, "base64") || hasToken(toks, "windash") {
		return buildTransformMatch(toks, patterns, requireAll), nil
	}

	switch modifier {
	case "", "contains":
		bare := modifier == ""
		return func(val interface{}) bool {
			s := stringify(val)
			return matchAnyOrAll(s, patterns, requireAll, func(v, p string) bool {
				// Sigma's bare `Field: ''` means "the value is empty". Under
				// the substring test below it matched every value (every
				// string contains ""), so SigmaHQ's `filter_*_empty` excluded
				// every event that had the field at all.
				if bare && p == "" {
					return v == ""
				}
				return strings.Contains(strings.ToLower(v), strings.ToLower(p))
			})
		}, nil

	case "startswith":
		return func(val interface{}) bool {
			s := stringify(val)
			return matchAnyOrAll(s, patterns, requireAll, func(v, p string) bool {
				return strings.HasPrefix(strings.ToLower(v), strings.ToLower(p))
			})
		}, nil

	case "endswith":
		return func(val interface{}) bool {
			s := stringify(val)
			return matchAnyOrAll(s, patterns, requireAll, func(v, p string) bool {
				return strings.HasSuffix(strings.ToLower(v), strings.ToLower(p))
			})
		}, nil

	case "re":
		// Compile all regex patterns up-front.
		regs := make([]*regexp.Regexp, 0, len(patterns))
		for _, p := range patterns {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("invalid regex '%s': %w", p, err)
			}
			regs = append(regs, re)
		}
		return func(val interface{}) bool {
			s := stringify(val)
			if requireAll {
				for _, re := range regs {
					if !re.MatchString(s) {
						return false
					}
				}
				return true
			}
			for _, re := range regs {
				if re.MatchString(s) {
					return true
				}
			}
			return false
		}, nil

	case "all":
		// "all" forces requireAll=true for the contains check on a list.
		return func(val interface{}) bool {
			s := stringify(val)
			for _, p := range patterns {
				if !strings.Contains(strings.ToLower(s), strings.ToLower(p)) {
					return false
				}
			}
			return true
		}, nil

	case "contains|all":
		return func(val interface{}) bool {
			s := stringify(val)
			for _, p := range patterns {
				if !strings.Contains(strings.ToLower(s), strings.ToLower(p)) {
					return false
				}
			}
			return true
		}, nil

	default:
		// Unknown modifier — fall back to equality / contains check.
		return func(val interface{}) bool {
			s := stringify(val)
			return matchAnyOrAll(s, patterns, requireAll, func(v, p string) bool {
				return strings.EqualFold(v, p)
			})
		}, nil
	}
}

// modifierTokens splits a Sigma modifier chain ("base64offset|contains") into
// its individual tokens for whole-token membership checks.
func modifierTokens(modifier string) []string {
	if modifier == "" {
		return nil
	}
	return strings.Split(modifier, "|")
}

// hasToken reports whether toks contains t (exact, so "gte" ≠ "gt").
func hasToken(toks []string, t string) bool {
	for _, x := range toks {
		if x == t {
			return true
		}
	}
	return false
}

// comparisonToken returns the string-comparison operator present in a modifier
// chain (contains/startswith/endswith/re), or "" if none.
func comparisonToken(toks []string) string {
	for _, t := range toks {
		switch t {
		case "contains", "startswith", "endswith", "re":
			return t
		}
	}
	return ""
}

// buildCIDRMatch matches when the event value is an IP inside any of the CIDR
// patterns (Sigma `|cidr`). List patterns are OR-ed.
func buildCIDRMatch(patterns []string) func(interface{}) bool {
	nets := make([]*net.IPNet, 0, len(patterns))
	for _, p := range patterns {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(p)); err == nil {
			nets = append(nets, n)
		}
	}
	return func(val interface{}) bool {
		ip := net.ParseIP(strings.TrimSpace(stringify(val)))
		if ip == nil {
			return false
		}
		for _, n := range nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
}

// requireNumericThresholds rejects a numeric modifier none of whose thresholds
// parse as numbers.
//
// One unparseable value among several is tolerated — the others still give the
// comparison meaning — but it is named in the error when nothing is left.
//
// "No threshold at all" and "no numeric threshold" get different messages on
// purpose: the first is a malformed rule file, the second is a value the author
// typed. Both are rejected either way, so only the message distinguishes them,
// and only a test that reads the message can tell the two branches apart.
func requireNumericThresholds(op string, patterns []string) error {
	if len(patterns) == 0 {
		return fmt.Errorf("|%s modifier has no threshold", op)
	}
	var bad []string
	for _, p := range patterns {
		if _, err := strconv.ParseFloat(strings.TrimSpace(p), 64); err != nil {
			bad = append(bad, p)
		}
	}
	if len(bad) == len(patterns) {
		return fmt.Errorf("|%s modifier has no numeric threshold (got %v)", op, bad)
	}
	return nil
}

// buildNumericMatch matches when the numeric event value satisfies the
// comparison against any threshold pattern (Sigma `|gt|gte|lt|lte`).
func buildNumericMatch(op string, patterns []string) func(interface{}) bool {
	return func(val interface{}) bool {
		fv, ok := toFloat(val)
		if !ok {
			return false
		}
		for _, p := range patterns {
			tv, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
			if err != nil {
				continue
			}
			switch op {
			case "gt":
				if fv > tv {
					return true
				}
			case "gte":
				if fv >= tv {
					return true
				}
			case "lt":
				if fv < tv {
					return true
				}
			case "lte":
				if fv <= tv {
					return true
				}
			}
		}
		return false
	}
}

// buildTransformMatch handles the value-encoding modifiers (base64 / base64offset
// / windash): it transforms each pattern into its encoded/dash-normalised form(s)
// and then applies the chain's comparison operator (default: contains for
// base64offset and windash — their outputs are substrings; equals for a bare
// base64).
func buildTransformMatch(toks, patterns []string, requireAll bool) func(interface{}) bool {
	// 1 つの元の値が展開した形（base64offset の 3 通り・windash の 5 通り）は OR。
	// `all` は元の値のあいだにだけ効く。展開した形を 1 列に並べて all を当てると
	// 「全部の綴りを同時に含む」を求め、普通のコマンドラインが一致しなくなる
	// （RuleEngine 側で Codex に指摘された形と同じ。#2415）。
	groups := make([][]string, 0, len(patterns))
	for _, p := range patterns {
		var forms []string
		switch {
		case hasToken(toks, "base64offset"):
			forms = append(forms, base64Offsets(p)...)
		case hasToken(toks, "base64"):
			forms = append(forms, base64.StdEncoding.EncodeToString([]byte(p)))
		}
		if hasToken(toks, "windash") {
			forms = append(forms, windashVariants(p)...)
		}
		groups = append(groups, forms)
	}

	cmp := comparisonToken(toks)
	if cmp == "" {
		if hasToken(toks, "base64") && !hasToken(toks, "base64offset") && !hasToken(toks, "windash") {
			cmp = "equals"
		} else {
			cmp = "contains"
		}
	}

	return func(val interface{}) bool {
		s := stringify(val)
		cmpFn := func(v, p string) bool {
			switch cmp {
			case "startswith":
				return strings.HasPrefix(strings.ToLower(v), strings.ToLower(p))
			case "endswith":
				return strings.HasSuffix(strings.ToLower(v), strings.ToLower(p))
			case "equals":
				return strings.EqualFold(v, p)
			default: // contains (base64/windash are always substring-style)
				return strings.Contains(strings.ToLower(v), strings.ToLower(p))
			}
		}
		groupMatches := func(forms []string) bool {
			for _, f := range forms {
				if cmpFn(s, f) {
					return true
				}
			}
			return false
		}
		if requireAll {
			for _, g := range groups {
				if !groupMatches(g) {
					return false
				}
			}
			return len(groups) > 0
		}
		for _, g := range groups {
			if groupMatches(g) {
				return true
			}
		}
		return false
	}
}

// base64Offsets returns the three base64 encodings of value as it would appear
// at byte offsets 0/1/2 within a larger base64 blob — the Sigma `base64offset`
// transform (mirrors pySigma's start/end slicing), so an encoded PowerShell
// payload matches regardless of its alignment in the command line.
func base64Offsets(value string) []string {
	startOffsets := [3]int{0, 2, 3}
	endOffsets := [3]int{0, -3, -2} // 0 == "to end"
	out := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + value))
		start := startOffsets[i]
		end := len(enc)
		if eo := endOffsets[(len(value)+i)%3]; eo < 0 {
			end = len(enc) + eo
		}
		if start < 0 || start > end || end > len(enc) {
			continue
		}
		out = append(out, enc[start:end])
	}
	return out
}

// windashVariants は、語の頭に立つ "-" / "/" を Windows のコマンドラインが同じに扱う
// 5 種の文字それぞれに置き換えた値を返す（Sigma の `windash`。pySigma の
// `\B[-/]\b` と同じ）。"powershell /enc" や Unicode のダッシュで "-enc" を
// すり抜ける形を捕まえる。
//
// ★"/" で書かれた値も展開する。以前は "-" を含む値しか展開しなかったので、
// SigmaHQ の `CommandLine|contains|windash: '/disable'` は "-disable" を見逃していた。
// 語の途中の "-" "/"（"foo-bar"・"a/b"）は旗ではないので替えない。
func windashVariants(p string) []string {
	return expandWindashFlags(p, []string{"-", "/", "–", "—", "―"})
}

// 旗の位置ごとに独立に 5 種へ展開する（"/c powershell -enc" の元の綴りも残る）。
// 旗が windashMaxFlags を超える値は組み合わせが膨らむので、元の値と、全部を同じ文字に
// 揃えた 5 通りだけにする。
const windashMaxFlags = 3

func expandWindashFlags(p string, chars []string) []string {
	locs := windashFlag.FindAllStringSubmatchIndex(p, -1)
	if len(locs) == 0 {
		return []string{p}
	}
	pos := make([]int, len(locs))
	for i, l := range locs {
		pos[i] = l[3] // 1 番目の組の終わり = 旗の文字の位置（"-" も "/" も 1 バイト）
	}
	if len(pos) > windashMaxFlags {
		out := []string{p}
		for _, c := range chars {
			out = append(out, windashFlag.ReplaceAllString(p, "${1}"+c+"${2}"))
		}
		return out
	}
	out := []string{""}
	prev := 0
	for _, at := range pos {
		seg := p[prev:at]
		next := make([]string, 0, len(out)*len(chars))
		for _, o := range out {
			for _, c := range chars {
				next = append(next, o+seg+c)
			}
		}
		out = next
		prev = at + 1
	}
	for i := range out {
		out[i] += p[prev:]
	}
	return out
}

// 語の頭に立つ "-" / "/"。前が語の文字でなく（行頭を含む）、後ろが語の文字。
var windashFlag = regexp.MustCompile(`(^|[^\w])[-/](\w)`)

// toFloat coerces a JSON-decoded event value (float64/int/json.Number/string) to
// a float for numeric comparison.
func toFloat(val interface{}) (float64, bool) {
	switch v := val.(type) {
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

// normalisePatterns converts a Sigma pattern value to []string and detects
// the "all" modifier embedded in compound keys like "contains|all".
func normalisePatterns(modifier string, pattern interface{}) ([]string, bool) {
	requireAll := strings.Contains(modifier, "all")

	switch v := pattern.(type) {
	case string:
		return []string{v}, requireAll
	case []interface{}:
		strs := make([]string, 0, len(v))
		for _, item := range v {
			strs = append(strs, fmt.Sprintf("%v", item))
		}
		return strs, requireAll
	case int, int64, float64, bool:
		return []string{fmt.Sprintf("%v", v)}, requireAll
	case nil:
		return []string{""}, requireAll
	default:
		return []string{fmt.Sprintf("%v", v)}, requireAll
	}
}

// matchAnyOrAll applies cmpFn to the value against all patterns.
// When requireAll=true, all patterns must match; otherwise any match suffices.
func matchAnyOrAll(val string, patterns []string, requireAll bool, cmpFn func(string, string) bool) bool {
	if requireAll {
		for _, p := range patterns {
			if !cmpFn(val, p) {
				return false
			}
		}
		return len(patterns) > 0
	}
	for _, p := range patterns {
		if cmpFn(val, p) {
			return true
		}
	}
	return false
}

// stringify converts an interface{} to a string for pattern matching.
func stringify(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

// ─── Condition Expression Compiler ───────────────────────────

// compileConditionExpr compiles the condition string into an evaluator.
// Supported forms:
//   - selection                  → single selection
//   - selection1 and selection2  → AND
//   - selection1 or selection2   → OR
//   - not selection              → negation
//   - 1 of selection*            → at least 1 of wildcard-matched selections
//   - all of selection*          → all wildcard-matched selections
func compileConditionExpr(
	condition string,
	selFuncs map[string]func(map[string]interface{}) bool,
	ruleTitle string,
) (func(map[string]interface{}) bool, error) {

	// Everything — including a bare "1 of selection*" — goes through the
	// tokeniser, so the quantifier form is compiled by ONE code path whether it
	// is the whole condition or one operand inside a larger expression.
	//
	// It used to be two paths: a whole-string regexp for the quantifier, and the
	// tokeniser for everything else. A quantifier appearing mid-expression —
	// which is how SigmaHQ writes exclusions —
	//
	//	condition: selection and not 1 of filter_main_* and not 1 of filter_optional_*
	//
	// missed the anchored regexp and reached the tokeniser, which had no notion
	// of "of": it resolved "1" as a selection name (absent → false), read "not 1"
	// as TRUE, then hit "of", recognised neither "and" nor "or", and **returned
	// what it had, silently discarding the rest of the condition**. The rule
	// compiled to `selection` alone. Every exclusion the rule carried was gone,
	// and nothing said so — the unresolved name is only slog.Debug.
	//
	// Measured on the live fleet: 381 of 2,297 enabled DB Sigma rules carry a
	// mid-expression quantifier and were evaluated without their filters. Three
	// of them ("Potential System DLL Sideloading From Non System Locations",
	// "Execution Of Non-Existing File", "Execution of Suspicious File Type
	// Extension") produced ~420 alerts/day on benign Windows telemetry —
	// System32 DLL loads that filter_main_generic exists to exclude.
	//
	// The detection engine's sigma-go evaluates the same rules correctly, so the
	// two engines disagreed on the same rule — see docs/検知ルールの二重管理とデプロイ.md.
	tokens := tokeniseCondition(condition)
	fn, pos, err := parseTokens(tokens, 0, selFuncs, ruleTitle)
	if err != nil {
		return nil, err
	}
	// Refuse to compile a condition we only partly understood. Returning the
	// prefix silently is what turned an unparsed "of" into a rule with no
	// exclusions; a compile error is at least reported and counted.
	if pos < len(tokens) {
		return nil, fmt.Errorf("condition %q: unparsed trailing tokens from %q", condition, strings.Join(tokens[pos:], " "))
	}
	return fn, nil
}

// reQuantifier matches the count part of "<N|all|any> of <target>".
var reQuantifier = regexp.MustCompile(`^(?:\d+|all|any)$`)

// compileQuantified compiles "<N|all|any> of <target>" against the selections
// whose name matches <target> ("sel*" prefix, or "them"/"*" for all of them).
func compileQuantified(
	quantifier, target string,
	selFuncs map[string]func(map[string]interface{}) bool,
) func(map[string]interface{}) bool {

	q := strings.ToLower(quantifier)
	t := strings.ToLower(target)
	// "them" (and a bare "*") means every selection — treating it as a literal
	// prefix matched zero selections, so "N of them" could never fire.
	matchAll := t == "them" || t == "*"
	prefix := strings.TrimSuffix(t, "*")

	var selected []func(map[string]interface{}) bool
	for name, fn := range selFuncs {
		if matchAll || strings.HasPrefix(strings.ToLower(name), prefix) {
			selected = append(selected, fn)
		}
	}

	if q == "all" {
		return func(event map[string]interface{}) bool {
			for _, fn := range selected {
				if !fn(event) {
					return false
				}
			}
			return len(selected) > 0
		}
	}
	// "1 of" / "any of" / numeric — treat all as "at least 1".
	return func(event map[string]interface{}) bool {
		for _, fn := range selected {
			if fn(event) {
				return true
			}
		}
		return false
	}
}

// tokeniseCondition splits the condition string into tokens (words / parens).
func tokeniseCondition(cond string) []string {
	// Normalise parentheses to space-separated tokens.
	cond = strings.ReplaceAll(cond, "(", " ( ")
	cond = strings.ReplaceAll(cond, ")", " ) ")
	raw := strings.Fields(cond)
	return raw
}

// parseTokens parses a full expression: one operand followed by any infix
// operators.
func parseTokens(
	tokens []string,
	pos int,
	selFuncs map[string]func(map[string]interface{}) bool,
	ruleTitle string,
) (func(map[string]interface{}) bool, int, error) {

	fn, newPos, err := parsePrimary(tokens, pos, selFuncs, ruleTitle)
	if err != nil {
		return nil, pos, err
	}
	return parseInfix(fn, newPos, tokens, selFuncs, ruleTitle)
}

// parsePrimary parses exactly ONE operand: "not <primary>", a parenthesised
// group, or a bare selection name. It deliberately stops before any infix
// operator.
//
// That restraint is the whole point. `not` used to recurse into parseTokens,
// which swallowed the rest of the expression, so
//
//	condition: selection and not download and not certconv
//
// compiled as `selection and not (download and not certconv)`. With
// download=false and certconv=true that yields `true and not(false)` = TRUE —
// the rule fires on exactly the input the second exclusion was added to
// suppress. Sigma binds `not` to a single operand (not > and > or).
//
// No shipped rule tripped this: every other `not` in the corpus sits at the end
// of its condition, where "the rest of the expression" is empty and the two
// readings coincide. It surfaced the first time a rule carried two exclusions.
func parsePrimary(
	tokens []string,
	pos int,
	selFuncs map[string]func(map[string]interface{}) bool,
	ruleTitle string,
) (func(map[string]interface{}) bool, int, error) {

	if pos >= len(tokens) {
		return func(_ map[string]interface{}) bool { return false }, pos, nil
	}

	tok := tokens[pos]

	if strings.ToLower(tok) == "not" {
		inner, newPos, err := parsePrimary(tokens, pos+1, selFuncs, ruleTitle)
		if err != nil {
			return nil, pos, err
		}
		return func(event map[string]interface{}) bool { return !inner(event) }, newPos, nil
	}

	if tok == "(" {
		inner, newPos, err := parseTokens(tokens, pos+1, selFuncs, ruleTitle)
		if err != nil {
			return nil, pos, err
		}
		if newPos < len(tokens) && tokens[newPos] == ")" {
			newPos++
		}
		return inner, newPos, nil
	}

	// "<N|all|any> of <target>" is ONE operand, so `not 1 of filter_main_*`
	// negates the whole quantifier rather than a selection literally named "1".
	// Consuming all three tokens here is what keeps the rest of the condition
	// from being discarded (see compileConditionExpr).
	if pos+2 < len(tokens) &&
		reQuantifier.MatchString(strings.ToLower(tok)) &&
		strings.ToLower(tokens[pos+1]) == "of" {
		return compileQuantified(tok, tokens[pos+2], selFuncs), pos + 3, nil
	}

	return resolveSelection(tok, selFuncs, ruleTitle), pos + 1, nil
}

// parseInfix handles binary operators (and, or) after a primary expression.
func parseInfix(
	left func(map[string]interface{}) bool,
	pos int,
	tokens []string,
	selFuncs map[string]func(map[string]interface{}) bool,
	ruleTitle string,
) (func(map[string]interface{}) bool, int, error) {

	if pos >= len(tokens) {
		return left, pos, nil
	}

	tok := strings.ToLower(tokens[pos])

	switch tok {
	case "and":
		right, newPos, err := parsePrimary(tokens, pos+1, selFuncs, ruleTitle)
		if err != nil {
			return nil, pos, err
		}
		combined := func(event map[string]interface{}) bool {
			return left(event) && right(event)
		}
		return parseInfix(combined, newPos, tokens, selFuncs, ruleTitle)

	case "or":
		right, newPos, err := parsePrimary(tokens, pos+1, selFuncs, ruleTitle)
		if err != nil {
			return nil, pos, err
		}
		combined := func(event map[string]interface{}) bool {
			return left(event) || right(event)
		}
		return parseInfix(combined, newPos, tokens, selFuncs, ruleTitle)

	case ")":
		// End of parenthesised group — return without consuming.
		return left, pos, nil

	default:
		return left, pos, nil
	}
}

// resolveSelection looks up a selection name, supporting wildcard suffix "*".
func resolveSelection(
	name string,
	selFuncs map[string]func(map[string]interface{}) bool,
	ruleTitle string,
) func(map[string]interface{}) bool {

	// Exact match
	if fn, ok := selFuncs[name]; ok {
		return fn
	}
	// Case-insensitive match
	nameLower := strings.ToLower(name)
	for k, fn := range selFuncs {
		if strings.ToLower(k) == nameLower {
			return fn
		}
	}
	// Wildcard suffix: "selection*" matches "selection", "selection_process", etc.
	if strings.HasSuffix(name, "*") {
		prefix := strings.ToLower(strings.TrimSuffix(name, "*"))
		var matched []func(map[string]interface{}) bool
		for k, fn := range selFuncs {
			if strings.HasPrefix(strings.ToLower(k), prefix) {
				matched = append(matched, fn)
			}
		}
		return func(event map[string]interface{}) bool {
			for _, fn := range matched {
				if fn(event) {
					return true
				}
			}
			return false
		}
	}

	slog.Debug("sigma: unresolved selection name", "name", name, "rule", ruleTitle)
	return func(_ map[string]interface{}) bool { return false }
}

// ─── DB Loader ───────────────────────────────────────────────

// loadSigmaRulesFromPool queries the database for active Sigma rules and loads them.
// pool must be *pgxpool.Pool; we avoid a hard import by using reflect-free type assertion.
func loadSigmaRulesFromPool(e *SigmaEvaluator, pool interface{}) error {
	return loadSigmaRulesFromPoolTyped(e, pool)
}

// LoadRuleWithFallbackTags compiles a rule like LoadRule, but substitutes
// `fallback` for the rule's tags when the YAML itself carries no attack.* tag.
//
// This exists for the `rules` table, where the MITRE attribution lives in the
// row's mitre_tags COLUMN rather than in the Sigma document — 65 of the 225
// migration-shipped Sigma rules have an empty `tags:` and a populated column,
// including "Process Hollowing via Suspicious Executable", the rule P4-6 was
// diagnosed on. server-detect reads the column, so it attributes those alerts
// correctly; a loader that only read the YAML would emit the same detection with
// mitre_technique NULL.
//
// That is not merely cosmetic. Cross-engine deduplication
// (dedup.deduplicateByTechnique) groups on mitre_technique and skips NULL rows
// entirely, so an unattributed alert is also an UNDEDUPLICABLE one: it would
// stand alongside server-detect's copy of the same finding forever.
func (e *SigmaEvaluator) LoadRuleWithFallbackTags(yamlContent string, fallback []string) error {
	return e.loadDBRule(yamlContent, fallback, 0, nil, "")
}

// loadDBRule compiles a rule from the `rules` table, carrying the row's declared
// severity so the API reports the same number the detection engine does.
func (e *SigmaEvaluator) loadDBRule(yamlContent string, fallback []string, dbSeverity int, platform []string, ruleID string) error {
	return e.loadDBRuleInTenant(yamlContent, fallback, dbSeverity, platform, ruleID, "")
}

// loadDBRuleInTenant は loadDBRule に持ち主のテナント（"" は共有）を足したもの。
func (e *SigmaEvaluator) loadDBRuleInTenant(yamlContent string, fallback []string, dbSeverity int, platform []string, ruleID, tenantID string) error {
	rule, err := parseSigmaYAML(yamlContent)
	if err != nil {
		return fmt.Errorf("parse sigma rule: %w", err)
	}
	if parseMITRETechFromTags(rule.Tags) == "" && len(fallback) > 0 {
		rule.Tags = append(append([]string{}, rule.Tags...), fallback...)
	}
	evaluateFn, err := compileSigmaCondition(rule)
	if err != nil {
		return fmt.Errorf("compile sigma condition '%s': %w", rule.Title, err)
	}
	rule.DBSeverity = dbSeverity
	rule.Platform = platform
	rule.DBRuleID = ruleID
	rule.TenantID = tenantID
	e.mu.Lock()
	e.rules = append(e.rules, &CompiledSigmaRule{Rule: rule, Evaluate: evaluateFn})
	if tenantID != "" {
		e.tenantRules++
	}
	e.mu.Unlock()
	return nil
}

// LoadedTitles returns the set of rule titles currently compiled into the
// evaluator. Used by the DB loader to keep a builtin from being shadowed by a
// same-titled row in the `rules` table: the two sources ship different matching
// logic under identical titles, and an alert naming a title that resolves to two
// different rules is unreadable.
func (e *SigmaEvaluator) LoadedTitles() map[string]bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make(map[string]bool, len(e.rules))
	for _, r := range e.rules {
		out[r.Rule.Title] = true
	}
	return out
}
