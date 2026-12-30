// Package rules implements the Sigma and behavioral detection rule engines.
//
// Sigma rules are evaluated using the github.com/bradleyjkemp/sigma-go library,
// which provides full Sigma v2 support including conditions, aggregations, and
// field modifiers (contains, endswith, startswith, re, cidr, etc.).
//
// Rules are pre-compiled at load time for performance. The compiled evaluator
// cache is protected by a sync.RWMutex for concurrent reads.
package rules

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	sigma "github.com/bradleyjkemp/sigma-go"
	"github.com/bradleyjkemp/sigma-go/evaluator"

	"github.com/edr-platform/server/internal/metrics"
)

// RuleMatch represents a detection rule match.
type RuleMatch struct {
	RuleID string
	// RuleKey は alerts.rule_key に入る「どの規則・検知器か」の安定した鍵
	// （store.AlertRuleKey*、台帳 P4-28）。RuleID のある一致（rules 表の行）は
	// 空でよい —— 書くときに rule:<RuleID> を導く。RuleID の無い Go の検知器は
	// detector:<名前> を必ず入れる（detection/alert_rule_key_gate_test.go）。
	RuleKey     string
	RuleName    string
	RuleType    string // yara|sigma|behavioral
	Severity    int
	Title       string
	Description string
	MITRETags   []string
	AutoIsolate bool
	AutoKill    bool
	// DedupKey optionally distinguishes alerts that share a Title but carry
	// DIFFERENT findings. Alert dedup is keyed on (agent, title) for a 5-minute
	// window, which is right for a state condition re-asserting on every event but
	// wrong for a correlation detector whose report GROWS: a discovery burst that
	// names 4 techniques, then 7, then 11 as the campaign unfolds emits the same
	// title each time, so every report after the first was silently dropped and the
	// techniques enumerated afterwards were never surfaced. Detectors that report a
	// changing set set DedupKey to that set; identical repeats still collapse, and
	// the title stays free of observed values so it keeps a stable identity.
	DedupKey string
	// DedupWindow overrides the 5-minute (agent, title[, DedupKey]) dedup window
	// for this match. Zero keeps the default. Used to fold a finding that is
	// structurally expected on every host (the .NET JIT's RWX pages in
	// powershell.exe) to one alert per agent per day instead of one per process.
	DedupWindow time.Duration
	// CorrelationOnly は「相関器の入力にだけ使い、アラートとしては書かない」一致。
	// DB の Sigma を api が持つ構成（既定）でも、server-detect は相関器の入力になる
	// 技法（CorrelationInputTechniques）の Sigma だけは評価する。アラートは api が
	// 書くので、ここで書くと同じ事象が 2 行になる。detection の束（statefulDetectors.observe）
	// が入口でこれを取り分け、ランサムウェア相関器にだけ渡す。
	CorrelationOnly bool
	// Sequence は SequenceEngine（時間窓の振る舞いルール）の一致であることを示す。
	// api の待機系（detection/stateful_standby.go、台帳 P5-25）は、RuleEngine の一致の
	// うちこれだけを書く。ルール名は DB の行なので、名前の一覧では見分けられない。
	Sequence bool
}

// DetectionRule defines a single detection rule.
type DetectionRule struct {
	ID          string
	Name        string
	Type        string
	Platform    []string
	Severity    int
	Content     string
	Enabled     bool
	AutoIsolate bool
	AutoKill    bool
	MITRETags   []string
	// TenantID は持ち主のテナント（rules.tenant_id、段階 2）。"" は全テナント共有。
	// テナントのルールは、そのテナントの端末のイベントにだけ当てる（EvaluateForTenant）。
	TenantID string
}

// compiledSigmaRule holds a rule and its pre-compiled evaluator.
type compiledSigmaRule struct {
	rule      *DetectionRule
	evaluator *evaluator.RuleEvaluator
	// category は logsource.category をそのまま持つ("" = 未指定)。
	// これが評価対象を絞るインデックスの鍵になる(logsource_index.go)。
	category string
	// correlationOnly: DB の Sigma を api が持つ構成で、相関器の入力のためだけに
	// コンパイルしたルール。一致は RuleMatch.CorrelationOnly で返る。
	correlationOnly bool
	// nullFields: ルールが `Field: null` で問う欄。評価の直前に「欄が無いか」を
	// 合成の欄としてイベントへ足す（sigma_compat.go の absentFieldsOverlay）。
	nullFields []string
}

// CorrelationInputTechniques は、DB の Sigma を api が持つ構成でも server-detect が
// 評価し続ける技法（前方一致。"T1222" は "T1222.002" も含む）。
//
// ランサムウェア相関器（detection/ransomware_correlator.go）は server-detect の中にあり、
// 前兆の軸（復旧妨害 T1490・サービス停止 T1489・広範囲の権限付与 T1222）を
// **RuleEngine の Sigma の一致**から受け取る。ところが DB の Sigma の所有権を api へ
// 移して（PR #671）から、server-detect は Sigma を 1 本もコンパイルしていなかった
// （起動ログ `compiled=0 skipped_owned_by_api=2291`）。相関器に届くのは file_burst の
// 暗号化の軸だけになり、2 軸を要る相関は構造的に鳴らなくなっていた（検証 EC2 で
// 90 日間 0 件。2026-12-10 に chmod 777 と file_burst を 15 分以内に揃えても出なかった）。
//
// 一覧は detection の classifyRansomwareSignal と一致していること
// （detection/ransomware_correlation_input_test.go が両方向を確かめる）。
var CorrelationInputTechniques = []string{"T1490", "T1489", "T1222"}

// isCorrelationInput は、ルールの MITRE の札が相関器の入力になる技法を含むかを返す。
// 札は "T1222.002" の形（rules.mitre_tags）だが、"attack.t1222.002" の形も受ける。
func isCorrelationInput(tags []string) bool {
	for _, tag := range tags {
		u := strings.ToUpper(strings.TrimSpace(tag))
		u = strings.TrimPrefix(u, "ATTACK.")
		for _, t := range CorrelationInputTechniques {
			if strings.HasPrefix(u, t) {
				return true
			}
		}
	}
	return false
}

// RuleEngine loads and evaluates detection rules.
type RuleEngine struct {
	mu           sync.RWMutex
	rules        map[string]*DetectionRule
	sigma        map[string]*compiledSigmaRule // pre-compiled sigma evaluators
	sequence     *SequenceEngine               // time-window correlation
	beacon       *BeaconDetector               // network periodicity (C2 beacon) detection
	c2fusion     *C2FusionScorer               // fuse beacon periodicity (S1) with TI reputation (S2)
	config       sigma.Config
	platformGate bool // when true, skip a rule whose Platform excludes the event's OS
	// dbSigmaOwned: when true this engine compiles the `rules` table's Sigma rules.
	//
	// Defaults to TRUE, so a RuleEngine built in isolation behaves the way it
	// always has. Ownership is a property of the deployed topology, not of the
	// library: only cmd/detection knows that an api server is also reading the
	// same table, so only cmd/detection turns this off. Encoding the deployment's
	// answer as the library default would make every direct user of RuleEngine
	// silently evaluate nothing. See SetDBSigmaEvaluation.
	dbSigmaOwned bool
	// index は「イベント種別 → 評価すべきルールID」の事前計算(logsource_index.go)。
	// 全ルールの線形総当たりが検知エンジンの律速なので、種別の合わないルールを外す。
	index *logsourceIndex
	// logsourceIndexGate が false なら index を使わず全ルールを評価する。
	// 絞り込みが原因で検知が落ちたと疑ったときに切り分けるためのエスケープハッチ。
	logsourceIndexGate bool
	// tenantRules はテナントのルール（TenantID あり）の数。0 なら呼び手は端末の
	// テナントを引かずに済む（HasTenantRules）。
	tenantRules int
}

// NewRuleEngine creates a RuleEngine with the default Sigma field mapping.
func NewRuleEngine() *RuleEngine {
	return &RuleEngine{
		rules:        make(map[string]*DetectionRule),
		sigma:        make(map[string]*compiledSigmaRule),
		sequence:     NewSequenceEngine(),
		beacon:       NewBeaconDetector(),
		c2fusion:     NewC2FusionScorer(),
		platformGate: true, // on by default; ops can disable via SetPlatformGate
		dbSigmaOwned: true, // library default: evaluate. cmd/detection turns this
		//                      off because the api server owns DB Sigma in the
		//                      deployed topology — see SetDBSigmaEvaluation.
		// on by default; ops can disable via SetLogsourceIndex.
		// 空のインデックスを先に置いておく(LoadRules 前に Evaluate されても
		// candidates() が nil スライスを返して全ルール0件、ではなく確実に
		// 全ルール評価にフォールバックするよう all を空にしておく)。
		logsourceIndexGate: true,
		index:              &logsourceIndex{byEventType: map[string][]string{}},
		// Field mapping translates Sigma's standard field names (PascalCase, Windows-centric)
		// to the proto JSON field names produced by our agents.
		config: sigma.Config{
			FieldMappings: map[string]sigma.FieldMapping{
				// Process events
				// process_image_path は image_load の「読み込んだ側」の実体（AlertPipeline と同じ別名）。
				"Image":       {TargetNames: []string{"imagePath", "Image", "image_path", "process_image_path"}},
				"CommandLine": {TargetNames: []string{"commandLine", "CommandLine", "command_line"}},
				// ingestion は parent_image で書く（parent_name は名前だけなので使わない）。
				"ParentImage":       {TargetNames: []string{"parentImagePath", "parent_image_path", "parent_image"}},
				"ParentCommandLine": {TargetNames: []string{"parentCommandLine", "parent_command_line"}},
				// 祖先の系統（api 側の AlertPipeline と同じく結合した文字列で見る）。
				"AncestorImages": {TargetNames: []string{"ancestry"}},
				"ProcessName":    {TargetNames: []string{"processName", "process_name", "ProcessName"}},
				"User":           {TargetNames: []string{"username", "User", "SubjectUserName"}},
				"ProcessId":      {TargetNames: []string{"pid", "ProcessId"}},
				// File events
				"TargetFilename": {TargetNames: []string{"path", "TargetFilename", "file_path"}},
				"FileName":       {TargetNames: []string{"path", "fileName"}},
				"FileExtension":  {TargetNames: []string{"extension"}},
				// Image-load events — the DLL side-loading / signer-mismatch rules select on
				// these Sigma names; ingestion emits the snake_case forms.
				//
				// migration 385（第 2 波）がこれらを使うルールを 3 件持ち込み、
				// TestMigrationSigmaFieldSupport が「このエンジンでは解決できない」と
				// 落ちたので別名を足してある。api が DB Sigma ルールを所有している現状
				// （PR #671）では AlertPipeline 側で解決されるので実害は出ないが、
				// EDR_SIGMA_DB_RULES=0 で所有権を detect に戻すロールバック経路が
				// 文書化されている。写像が無いままだと、その切り戻しで **この 3 件だけが
				// 黙って落ちる**。切り戻しは事故の最中に行う操作なので、そこで被覆が
				// 減るのは最も避けたい。
				//
				// 元キーは ingestion/handler.go が出している名前に合わせてある
				// （image_loaded ← ImagePath / signature_status / signer）。
				"ImageLoaded":      {TargetNames: []string{"image_loaded", "imageLoaded", "image_path", "ImageLoaded"}},
				"SignatureStatus":  {TargetNames: []string{"signature_status", "signatureStatus", "SignatureStatus"}},
				"Signature":        {TargetNames: []string{"signer", "signature", "Signature"}},
				"OriginalFileName": {TargetNames: []string{"original_file_name", "originalFileName", "OriginalFileName"}},
				// 作業ディレクトリ（P4-38）。api が DB Sigma を持つ今は AlertPipeline 側で
				// 解決されるが、EDR_SIGMA_DB_RULES=0 の切り戻しで黙って落ちないよう揃える。
				"CurrentDirectory": {TargetNames: []string{"current_directory", "currentDirectory", "CurrentDirectory"}},
				// Auth events — LogonType-derived method and the failure status code.
				"auth_method":    {TargetNames: []string{"auth_method", "authMethod"}},
				"failure_reason": {TargetNames: []string{"failure_reason", "failureReason"}},
				// Process environment (LD_PRELOAD / GCONV_PATH runtime injection rules).
				"environment": {TargetNames: []string{"environment", "env_vars", "envVars"}},
				// GeoIP enrichment + network direction (opt-in country rule).
				"country_code": {TargetNames: []string{"country_code", "countryCode"}},
				"direction":    {TargetNames: []string{"direction"}},
				// Network events
				"DestinationIp":   {TargetNames: []string{"dstIp", "dst_ip", "DestinationIp"}},
				"DestinationPort": {TargetNames: []string{"dstPort", "dst_port", "DestinationPort"}},
				"SourceIp":        {TargetNames: []string{"srcIp", "src_ip", "SourceIp"}},
				"SourcePort":      {TargetNames: []string{"srcPort", "src_port", "SourcePort"}},
				"Protocol":        {TargetNames: []string{"protocol", "Protocol"}},
				// DNS events
				"QueryName": {TargetNames: []string{"query", "QueryName"}},
				"QueryType": {TargetNames: []string{"queryType", "query_type", "QueryType"}},
				// Auth events
				"SubjectUserName": {TargetNames: []string{"username", "SubjectUserName"}},
				"LogonType":       {TargetNames: []string{"logon_type", "LogonType"}},
				// Metadata
				"ComputerName": {TargetNames: []string{"hostname", "ComputerName"}},
				"Platform":     {TargetNames: []string{"platform", "Platform"}},
				// Sysmon-form fields the agent emits under native names. Without these
				// aliases, shipped DB sigma rules keyed on the Sysmon names (LSASS
				// GrantedAccess, registry TargetObject, process-hollowing SourceImage)
				// are silently inert in this engine even though the api-server
				// AlertPipeline resolves them. See TestMigrationSigmaFieldSupport.
				"TargetImage":   {TargetNames: []string{"target_image", "TargetImage"}},
				"SourceImage":   {TargetNames: []string{"source_image", "SourceImage"}},
				"GrantedAccess": {TargetNames: []string{"access_mask", "GrantedAccess"}},
				"TargetObject":  {TargetNames: []string{"key_path", "keyPath", "TargetObject"}},
				"Details":       {TargetNames: []string{"value_data", "Details"}},
				"EventType":     {TargetNames: []string{"operation", "EventType"}},
			},
		},
	}
}

// LoadRules replaces the current rule set with new rules and recompiles them.
func (e *RuleEngine) LoadRules(rules []*DetectionRule) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.rules = make(map[string]*DetectionRule, len(rules))
	e.sigma = make(map[string]*compiledSigmaRule, len(rules))

	compiled := 0
	failed := 0
	skipped := 0
	correlationOnly := 0
	e.tenantRules = 0

	for _, r := range rules {
		e.rules[r.ID] = r
		if r.TenantID != "" {
			e.tenantRules++
		}

		if r.Type == "sigma" {
			// Ownership gate. Since P4-6 the api server's AlertPipeline also loads
			// the `rules` table, so a DB Sigma rule is evaluated TWICE per event —
			// once here and once there — and one event becomes two alert rows.
			// Dedup merges them but does not delete them, so the duplication is
			// real, persisted, and visible to anything that counts rows.
			//
			// Exactly one engine must own them. The default owner is the api,
			// because this consumer lags chronically (docs/検知ルールの二重管理と
			// デプロイ.md) and a rule that fires late is worse than the same rule
			// firing promptly elsewhere.
			//
			// Only Sigma compilation is gated. Sequence/behavioural rules below and
			// e.rules lookups are untouched — those have no counterpart on the api
			// side, and dropping them would be a coverage loss rather than a
			// de-duplication.
			//
			// 例外は相関器の入力になる技法（CorrelationInputTechniques）。所有権が
			// api にあっても評価するが、一致は CorrelationOnly で返し、書かない。
			corrOnly := false
			if !e.dbSigmaOwned {
				if !isCorrelationInput(r.MITRETags) {
					skipped++
					continue
				}
				corrOnly = true
			}
			cs, err := compileSigmaRule(r, e.config)
			if err != nil {
				// A rule that fails to compile is enabled in the DB yet never
				// evaluated — silent dead coverage. Name it so ops can see which
				// rules are dark (previously this was swallowed unlogged).
				slog.Warn("Sigmaルールのコンパイルに失敗しました(未評価)",
					"rule", r.Name, "id", r.ID, "error", err)
				failed++
				continue
			}
			cs.correlationOnly = corrOnly
			e.sigma[r.ID] = cs
			if corrOnly {
				correlationOnly++
			} else {
				compiled++
			}
		}
	}

	slog.Info("Sigmaルールをロードしました",
		"compiled", compiled, "failed", failed,
		"skipped_owned_by_api", skipped, "correlation_only", correlationOnly,
		"db_sigma_owner", ownerName(e.dbSigmaOwned))

	// 評価対象を絞るインデックスを張り直す。ルール集合が変わるたびに必要。
	e.index = buildLogsourceIndex(e.rules, e.sigma)

	// Load sequence rules (behavioral rules with window+threshold directives).
	// テナントのルールも読む（段階 2）。SequenceEngine はテナントのルールに、その
	// テナントのイベントだけを数える（ObserveForTenant → groupKeyFor）。
	e.sequence.LoadRules(rules)
}

// HasTenantRules はテナントのルールが 1 本でも読み込まれているかを返す。false なら
// 呼び手は端末のテナントを引かなくてよい（EvaluateForTenant に "" を渡すのと同じ）。
func (e *RuleEngine) HasTenantRules() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.tenantRules > 0
}

// SetPlatformGate toggles the OS-scoping gate. It is on by default; the detection
// service can turn it off (EDR_RULE_PLATFORM_GATE=0) as an escape hatch if a
// mislabeled rule platform ever suppresses a real detection.
// SetDBSigmaEvaluation decides whether THIS engine compiles the `rules` table's
// Sigma rules.
//
// It is driven by the same EDR_SIGMA_DB_RULES switch the api server reads, with
// the opposite sense, so the two processes cannot both evaluate them and cannot
// both skip them: one variable, one owner. Default (unset) = the api owns them
// and this engine skips, which is the de-duplicated configuration.
//
// Setting EDR_SIGMA_DB_RULES=0 hands ownership back here — the escape hatch for
// an operator who needs the api to shed the load, or who hits a rule the api
// evaluates differently. It is deliberately not two independent knobs: the
// failure mode of independent knobs is silent double-evaluation or silent zero
// coverage, and neither announces itself.
func (e *RuleEngine) SetDBSigmaEvaluation(own bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dbSigmaOwned = own
}

func ownerName(ownedHere bool) string {
	if ownedHere {
		return "server-detect"
	}
	return "server-api"
}

func (e *RuleEngine) SetPlatformGate(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.platformGate = on
	// 時間窓の規則（SequenceEngine）にも同じスイッチを効かせる。
	e.sequence.setPlatformGate(on)
}

// SetLogsourceIndex toggles the event-type narrowing. It is on by default; the
// detection service can turn it off (EDR_RULE_LOGSOURCE_INDEX=0) if a rule ever
// stops firing and the index is suspected. Turning it off restores the previous
// behaviour exactly (every rule evaluated against every event).
func (e *RuleEngine) SetLogsourceIndex(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logsourceIndexGate = on
}

// GetRule retrieves a rule by ID.
func (e *RuleEngine) GetRule(id string) *DetectionRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.rules[id]
}

// Evaluate runs all applicable rules against a flat event map.
// evt must be a map[string]interface{} produced by EventEnvelope.FlatMap().
func (e *RuleEngine) Evaluate(ctx context.Context, evt interface{}) ([]*RuleMatch, error) {
	return e.EvaluateForTenant(ctx, evt, "")
}

// EvaluateForTenant は Evaluate と同じ。共有のルールに加えて、tenant のルールも当てる
// （段階 2）。tenant が "" ならテナントのルールはどれも当てない。
func (e *RuleEngine) EvaluateForTenant(ctx context.Context, evt interface{}, tenant string) ([]*RuleMatch, error) {
	return e.EvaluateForTenantAt(ctx, evt, tenant, time.Time{})
}

// EvaluateForTenantAt は EvaluateForTenant に、イベントが端末で起きた時刻を足したもの。
// 時間窓の規則（SequenceEngine）は窓をこの時刻で数える。ゼロなら処理した時刻で数える。
//
// ★**処理した時刻で数えると、溜まったイベントを流し直すたびに窓が潰れる。**
// 実測（2026-12-03、検証 EC2）: detection を 1 分半止めて戻すと、止まっていた間の
// RHEL のプロセス起動が数秒で流し直され、「5 秒以内に 100 件以上のプロセス生成」が
// 実際には起きていないのに鳴った（待機系は同じイベントを実時間で受けて鳴らさなかった）。
func (e *RuleEngine) EvaluateForTenantAt(ctx context.Context, evt interface{}, tenant string, at time.Time) ([]*RuleMatch, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	flatMap, ok := evt.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("expected map[string]interface{}, got %T", evt)
	}

	var matches []*RuleMatch

	// The agent stamps every event with the reporting OS (linux/windows/darwin).
	// A rule scoped to a specific OS must not be evaluated against another OS's
	// telemetry — that is how a MacOS-only Sigma rule ("File and Directory
	// Discovery - MacOS") false-matches Linux processes.
	eventPlatform, _ := flatMap["platform"].(string)

	// 評価対象をイベント種別で絞る(logsource_index.go)。全ルールの線形総当たりが
	// 検知エンジンの律速で、2,500 ルールでは 1 イベント 31.4 ミリ秒・42,500 allocs かかる。
	// ゲートが off のときと未知のイベント種別では index.all(= 全ルール)にフォールバックし、
	// 従来と同じ挙動になる。絞り込みで検知が変わってはいけない。
	eventType, _ := flatMap["type"].(string)
	candidates := e.index.all
	if e.logsourceIndexGate {
		// 終了イベントは process_termination で引く（process_creation を当てない）。
		// 下の時間窓の規則には元の eventType を渡す（process_termination.go の注記）。
		candidates = e.index.candidates(SigmaEventType(flatMap))
	}

	for _, id := range candidates {
		rule := e.rules[id]
		if rule == nil || !rule.Enabled {
			continue
		}
		// ほかのテナントのルールは当てない（段階 2）。
		if rule.TenantID != "" && rule.TenantID != tenant {
			continue
		}
		// Counted, not just skipped. Until 2026-08-04 the agent never stamped
		// EventBatch.Platform, so eventPlatform was always "unknown" and this gate
		// fell through its fail-open branch for every event — a no-op since the day
		// it shipped. Now that agents report their OS the gate actually removes
		// evaluations, and that is a behaviour change ops must be able to see:
		// a rule carrying a WRONG platform label stops matching, silently.
		// Watch edr_rules_platform_gated_total by platform after rollout.
		if e.platformGate && !platformMatchesEvent(rule.Platform, eventPlatform) {
			metrics.RulesPlatformGated.WithLabelValues(canonPlatform(eventPlatform)).Inc()
			continue
		}

		var matched bool
		var err error

		switch rule.Type {
		case "sigma":
			matched, err = e.evaluateSigma(ctx, id, flatMap)
		case "behavioral":
			matched, err = e.evaluateBehavioral(rule, flatMap)
		default:
			continue
		}

		if err != nil {
			// 評価できなかったルールを「一致しなかった」と同じ扱いに
			// していました。検知が1本静かに減り、症状はアラートが出ない
			// ことだけです。一致しなかったのと、見られなかったのは別です。
			metrics.BackgroundFailed("rule_engine", err,
				"ルールを評価できませんでした。この1本は今回のイベントに適用されていません",
				"rule", rule.ID, "type", rule.Type)
			continue
		}
		if !matched {
			continue
		}

		matches = append(matches, &RuleMatch{
			RuleID:      rule.ID,
			RuleName:    rule.Name,
			RuleType:    rule.Type,
			Severity:    rule.Severity,
			Title:       fmt.Sprintf("[%s] %s", strings.ToUpper(rule.Type), rule.Name),
			Description: fmt.Sprintf("ルール '%s' に一致しました", rule.Name),
			MITRETags:   rule.MITRETags,
			AutoIsolate: rule.AutoIsolate,
			AutoKill:    rule.AutoKill,
			// 相関にだけ使う Sigma の一致（上の CorrelationInputTechniques）。
			CorrelationOnly: rule.Type == "sigma" && e.sigma[id] != nil && e.sigma[id].correlationOnly,
		})
	}

	// Run sequence (time-window) correlation engine.
	// The sequence engine is lock-free internally; call outside the read lock.
	agentID, _ := flatMap["agent_id"].(string)
	// eventType は上のインデックス絞り込みで取得済み。
	seqMatches := e.sequence.ObserveForTenantAt(agentID, eventType, tenant, flatMap, at)
	matches = append(matches, seqMatches...)

	// Network periodicity (C2 beacon) detection — process signature-free call-home.
	// Ph1 fusion: feed the destination's threat-intel verdict (S2) into the fusion
	// scorer on every network event, then fuse it with a fired beacon (S1) so a
	// periodic beacon to a known-malicious destination escalates to critical.
	if eventType == "network" {
		dst := beaconDstIP(flatMap)
		e.c2fusion.ObserveTI(agentID, dst, tiSignalFromEvent(flatMap))
		e.c2fusion.ObserveNetwork(agentID, dst) // S5 fleet-rarity bookkeeping
		// **DNS リゾルバ宛ては数えない。** 名前解決は定期的で当然だし、
		// **リゾルバ自体は C2 の宛先ではない**（C2 のドメインは問い合わせの
		// 中身に在る）。DNS を使った C2 はクエリのパターンを見る別の検知器
		// （DNSトンネリング）の担当で、ここで数えるのは二重計上。
		//
		// 実測 (2026-09-06、検証EC2): 残っていたビーコン誤検知のうち
		// `10.0.0.2` 宛ては**全件 53/udp**、つまり VPC のリゾルバだった。
		//
		// **接続元が決まった置き場所の SSM エージェント**も数えない（実測
		// 2026-10-23: 残っていたビーコン誤検知は全 4 台とも ssm-agent-worker）。
		// 判定は実行ファイルのフルパスだけ。詳細は beacon_exclude_image.go。
		if e.beaconCounts(flatMap) {
			if bm := e.beacon.Observe(agentID, dst, beaconBytesSent(flatMap)); bm != nil {
				matches = append(matches, e.c2fusion.Fuse(bm))
			}
		}
	}

	return matches, nil
}

// platformMatchesEvent reports whether a rule scoped to rulePlatforms should be
// evaluated against an event from eventPlatform. It is deliberately permissive so
// the gate only removes clear cross-OS mismatches, never real detections:
//   - a rule with no platform, or one spanning every supported OS (SigmaHQ
//     category-only rules with no logsource.product), is universal → always run;
//   - an unknown/empty event platform is never gated out (fail-open: better a
//     rare cross-platform FP than silently dropping detection);
//   - darwin and macos are the same OS — agents report "darwin" (runtime.GOOS)
//     while SigmaHQ logsource.product is "macos", so equality alone would wrongly
//     stop MacOS rules from ever matching MacOS events.
//
// PlatformMatchesEvent is the exported form, for the api server's Sigma
// evaluator.
//
// Exported rather than reimplemented: this gate and its canonical-spelling table
// are already pinned by platform_contract_test.go (darwin≡macos, unknown OS
// fail-open, unlabelled rule ungated), and a second copy would drift from those
// tests the first time a spelling is added. The api needs it because DB Sigma
// rules moved to that engine — see SetDBSigmaEvaluation — and it had no platform
// scoping of its own.
func PlatformMatchesEvent(rulePlatforms []string, eventPlatform string) bool {
	return platformMatchesEvent(rulePlatforms, eventPlatform)
}

func platformMatchesEvent(rulePlatforms []string, eventPlatform string) bool {
	if len(rulePlatforms) == 0 {
		return true
	}
	ep := canonPlatform(eventPlatform)
	if ep == "" { // unknown / unrecognized event OS → fail-open
		return true
	}
	for _, rp := range rulePlatforms {
		if canonPlatform(rp) == ep {
			return true
		}
	}
	return false
}

// CanonPlatform is the exported form, so the api server labels
// edr_rules_platform_gated_total with the same bounded value set this engine
// does. Labelling it with anything else (a service name, the raw string) either
// breaks the existing dashboards or gives the counter unbounded cardinality.
func CanonPlatform(p string) string { return canonPlatform(p) }

// canonPlatform folds the OS spellings the rules and agents use into a single
// canonical token (linux/windows/macos); "" for anything unrecognized.
func canonPlatform(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "linux":
		return "linux"
	case "windows", "win":
		return "windows"
	case "macos", "darwin", "osx", "macosx", "mac":
		return "macos"
	default:
		return ""
	}
}

// beaconDstIP extracts the destination IP from a flattened network event, tolerating the
// field-name variants the agents emit.
// ObserveDNSForFusion feeds a DNS resolution into the C2 fusion scorer: the answer IPs
// (so a later beacon to them is not treated as raw-IP, S6) and whether the query was
// DGA-like (S4). The DGA verdict is computed by the caller (detection.AnalyzeDGA) so the
// rules package need not import detection. Called from the Engine's DNS handling path.
func (e *RuleEngine) ObserveDNSForFusion(agentID string, answers []string, dgaSuspicious bool) {
	e.c2fusion.ObserveDNS(agentID, answers, dgaSuspicious)
}

// beaconDstIsDNS は宛先が DNS（ポート 53）かを返す。
//
// **ポートが取れないときは false**（DNS だと決めつけない）。取れないものを
// 「たぶん DNS」と読んで外すと、検知が黙って減る。
func beaconDstIsDNS(flatMap map[string]interface{}) bool {
	for _, k := range []string{"dstPort", "dst_port", "DestinationPort", "destinationPort"} {
		switch v := flatMap[k].(type) {
		case string:
			if v == "53" {
				return true
			}
		case float64:
			if v == 53 {
				return true
			}
		case int:
			if v == 53 {
				return true
			}
		case int64:
			if v == 53 {
				return true
			}
		case uint32:
			if v == 53 {
				return true
			}
		case uint64:
			if v == 53 {
				return true
			}
		}
	}
	return false
}

func beaconDstIP(flatMap map[string]interface{}) string {
	for _, k := range []string{"dstIp", "dst_ip", "DestinationIp", "destinationIp"} {
		if s, ok := flatMap[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// beaconBytesSent extracts the outbound byte count from a flattened network event for the
// payload-size regularity axis, tolerating the numeric types JSON/proto decoding produces.
// Returns 0 when absent, which the detector treats as "no size telemetry".
func beaconBytesSent(flatMap map[string]interface{}) uint64 {
	for _, k := range []string{"bytes_sent", "bytesSent", "BytesSent"} {
		switch v := flatMap[k].(type) {
		case uint64:
			return v
		case int64:
			if v > 0 {
				return uint64(v)
			}
		case int:
			if v > 0 {
				return uint64(v)
			}
		case float64:
			if v > 0 {
				return uint64(v)
			}
		}
	}
	return 0
}

// evaluateSigma runs a pre-compiled Sigma evaluator against the event map.
func (e *RuleEngine) evaluateSigma(ctx context.Context, ruleID string, event map[string]interface{}) (matched bool, evalErr error) {
	cs, ok := e.sigma[ruleID]
	if !ok {
		return false, nil // uncompiled rule (compilation failed at load time)
	}

	// Defence in depth: a rule must never be able to kill the detection server.
	// sigma-go panics on constructs it does not fully implement (observed: nil
	// dereference on aggregation conditions), and rules arrive from community
	// feeds we do not control, so any endpoint event could otherwise crash the
	// process. Contain the blast radius to the one rule and keep consuming events.
	defer func() {
		if r := recover(); r != nil {
			slog.Error("Sigmaルール評価中にpanicが発生しました(該当ルールのみ不一致として継続)",
				"rule_id", ruleID, "panic", r)
			matched, evalErr = false, fmt.Errorf("sigma rule %s panicked: %v", ruleID, r)
		}
	}()

	if len(cs.nullFields) > 0 {
		event = absentFieldsOverlay(event, cs.nullFields, e.config)
	}
	result, err := cs.evaluator.Matches(ctx, event)
	if err != nil {
		return false, err
	}
	return result.Match, nil
}

// stripDetectionTimeframe removes a `timeframe:` entry from the detection block.
// See compileSigmaRule for why (sigma-go v0.6.6 cannot parse it).
func stripDetectionTimeframe(content string) string {
	if !strings.Contains(content, "timeframe:") {
		return content
	}
	lines := strings.Split(content, "\n")
	out := lines[:0]
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		// Only drop the indented key inside a block, never a top-level field.
		if strings.HasPrefix(trimmed, "timeframe:") && ln != trimmed {
			continue
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// evaluateBehavioral matches behavioral sequence rules against an event map.
// These rules check for specific field patterns without full Sigma syntax.
func (e *RuleEngine) evaluateBehavioral(rule *DetectionRule, event map[string]interface{}) (bool, error) {
	// Behavioral rules are expressed as simple key:value pairs in the content field.
	// Format: "field: value\nfield2: value2" — ALL conditions must match (AND logic).
	for _, line := range strings.Split(rule.Content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		field := strings.TrimSpace(line[:idx])
		value := strings.ToLower(strings.TrimSpace(line[idx+1:]))

		eventVal, ok := event[field]
		if !ok {
			return false, nil
		}
		if !strings.Contains(strings.ToLower(fmt.Sprintf("%v", eventVal)), value) {
			return false, nil
		}
	}
	return true, nil
}

// ─── Compilation ──────────────────────────────────────────────

// compileSigmaRule parses a Sigma YAML rule and builds a ready-to-use evaluator.
func compileSigmaRule(rule *DetectionRule, config sigma.Config) (*compiledSigmaRule, error) {
	// Expand `all of <prefix>*` conditions that sigma-go cannot parse (see
	// expandAllOfWildcards). No-op for rules without that pattern.
	content := expandAllOfWildcards(rule.Content)
	// Work around a sigma-go v0.6.6 bug: Detection.UnmarshalYAML decodes the whole
	// `detection:` mapping into the time.Duration field instead of the timeframe
	// value (rule_parser.go: `node.Decode(&d.Timeframe)` should be `value.Decode`).
	// Any rule carrying `timeframe:` therefore fails to parse with the misleading
	// "line N: cannot unmarshal !!map into time.Duration", pointing at the first
	// line of the detection block. Such rules were silently skipped entirely.
	// Dropping the key lets the rest of the rule evaluate; the time bound is not
	// enforced by this evaluator either way.
	content = stripDetectionTimeframe(content)
	parsed, err := sigma.ParseRule([]byte(content))
	if err != nil {
		return nil, fmt.Errorf("parse sigma rule '%s': %w", rule.Name, err)
	}

	// Reject aggregation conditions (`... | count() > 10`) at COMPILE time. The
	// sigma-go v0.6.6 evaluator does not implement them and dereferences a nil
	// aggregation state when a matching event arrives — a panic that would take
	// the whole detection server down, triggered by ordinary endpoint telemetry.
	// Failing to compile is the safe outcome: the rule is skipped deliberately and
	// visibly instead of being a latent crash. (Until now these rules happened to
	// be shielded only because the timeframe bug above stopped them parsing at all.)
	for _, c := range parsed.Detection.Conditions {
		if c.Aggregation != nil {
			return nil, fmt.Errorf("sigma rule '%s': 集約条件(count/sum等)は評価器が未実装で"+
				"一致時にpanicするため無効化しました。ルールを非集約の形に書き換えてください", rule.Name)
		}
	}

	// sigma-go が評価できない書き方（`Field: null`・`|windash`）を書き換え、
	// それでも読めない修飾子はここで落とす（sigma_compat.go）。
	nullFields, err := adaptSigmaRule(&parsed)
	if err != nil {
		return nil, fmt.Errorf("sigma rule '%s': 評価器が読めない書き方です: %w", rule.Name, err)
	}

	// Default behavior is case-insensitive (standard Sigma v2 behavior).
	// WithConfig applies field name mappings from our canonical map above.
	eval := evaluator.ForRule(parsed,
		evaluator.WithConfig(config),
		evaluator.WithPlaceholderExpander(literalPlaceholder),
	)

	return &compiledSigmaRule{
		rule:       rule,
		evaluator:  eval,
		nullFields: nullFields,
		category:   strings.ToLower(strings.TrimSpace(parsed.Logsource.Category)),
	}, nil
}
