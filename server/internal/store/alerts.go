package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/edr-platform/server/internal/metrics"
	"log/slog"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/agentstatus"
	tenantcrypto "github.com/edr-platform/server/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
)

// AlertStore handles all alert-related database operations.
type AlertStore struct {
	pool      *pgxpool.Pool
	encryptor *tenantcrypto.Encryptor
	// publisher is an optional NATS connection used to emit investigation
	// trigger messages when a high-severity alert is saved.
	publisher *nats.Conn
}

// WithPublisher attaches a NATS connection to the AlertStore so that
// SaveAlert can publish investigation trigger messages for high-severity
// alerts.  Calling this with nil is a no-op.
func (s *AlertStore) WithPublisher(nc *nats.Conn) *AlertStore {
	s.publisher = nc
	return s
}

func NewAlertStore(db *DB) *AlertStore {
	return &AlertStore{pool: db.Pool()}
}

// Pool exposes the underlying connection pool for operations not covered by AlertStore methods.
func (s *AlertStore) Pool() *pgxpool.Pool { return s.pool }

// WithEncryptor attaches a tenant Encryptor to the AlertStore, enabling
// AES-256-GCM encryption of raw_event data at rest.  Calling this with a nil
// encryptor is a no-op (encryption remains disabled).
func (s *AlertStore) WithEncryptor(enc *tenantcrypto.Encryptor) *AlertStore {
	s.encryptor = enc
	return s
}

// StoredAlert mirrors the alerts table.
type StoredAlert struct {
	ID       string  `json:"id"`
	RuleID   *string `json:"rule_id,omitempty"`
	RuleName *string `json:"rule_name,omitempty"`
	// RuleKey は「どの規則・検知器が鳴らしたか」の安定した鍵（alerts.rule_key、
	// migration 578、台帳 P4-28）。rule_id は rules 表の行しか指せないので、
	// builtin Sigma と Go の検知器はこちらでだけ辿れる。形は
	// rule:<rules.id> / builtin:<題名> / detector:<名前>（AlertRuleKey* を使う）。
	// 書くときに空なら rule_id から rule:<id> を導く。どちらも無い書き手は
	// detection/alert_rule_key_gate_test.go が落とす。空で読めたら列ができる前の行。
	RuleKey  string `json:"rule_key,omitempty"`
	AgentID  string `json:"agent_id"`
	Hostname string `json:"agent_hostname"`
	OS       string `json:"agent_os"`
	Severity int    `json:"severity"`
	Status   string `json:"status"`
	Title    string `json:"title"`
	// Source は「どの検知経路が鳴らしたか」。空なら列の既定 'custom' になる。
	//
	// これが空のまま保存されていたため、検証環境の 797,729 件のうち
	// **796,869 件（99.9%）が 'custom'** で、Sigma ビルトイン / DB Sigma /
	// IOC / 異常検知 / 相関のどれが鳴らしたのかを DB から区別できなかった。
	// 「どの経路が死んでいるか」をアラートの接頭辞（[Sigma] 等）から推測する
	// しかなかったのは、この列が埋まっていなかったから。
	Source       string   `json:"source,omitempty"`
	Description  *string  `json:"description,omitempty"`
	EventIDs     []string `json:"event_ids,omitempty"`
	MITRETech    *string  `json:"mitre_technique,omitempty"`
	AnomalyScore *float64 `json:"anomaly_score,omitempty"`
	// AnomalySource は AnomalyScore の由来（'ueba' | 'zscore'）。同じ列に
	// 意味の違う 2 つの値が入るため、どちらかを記録しないと読み手が
	// 区別できない。migration 473。空なら列は NULL のままになる。
	AnomalySource string   `json:"anomaly_source,omitempty"`
	AIAnalyzed    bool     `json:"ai_analyzed"`
	AIIsThreat    *bool    `json:"ai_is_threat,omitempty"`
	AISeverity    *int     `json:"ai_severity,omitempty"`
	AIConfidence  *float64 `json:"ai_confidence,omitempty"`
	AIThreatName  *string  `json:"ai_threat_name,omitempty"`
	AISummary     *string  `json:"ai_summary,omitempty"`
	AIReport      *string  `json:"ai_report,omitempty"`
	AIAttackChain []string `json:"ai_attack_chain,omitempty"`
	AIMITRETags   []string `json:"ai_mitre_tags,omitempty"`
	// Tags are the operator-applied labels written by POST /alerts/bulk-tag.
	// Stored as a JSONB array of strings; always serialised, never omitted, so
	// a client can tell "no tags" from "this build does not report tags".
	Tags           []string `json:"tags"`
	AssignedTo     *string  `json:"assigned_to,omitempty"`
	AssignedToName *string  `json:"assigned_to_name,omitempty"`
	CommentCount   int      `json:"comment_count"`
	// Occurrences は、このアラートに重複排除で畳まれた分を含めて**何回鳴ったか**。
	// 1 なら畳まれた行は無い。数え方は occurrencesSQL。
	Occurrences int        `json:"occurrences"`
	ResolvedAt  *time.Time `json:"resolved_at,omitempty"`
	// EventTime はイベントが端末で実際に起きた時刻。NULL (nil) は
	// 「発生時刻を保持していない」であって「遅れが無い」ではない。
	// CreatedAt は行を書いた時刻なので、検知が遅れると両者はずれる。
	// 画面はこちらを優先し、無ければ CreatedAt に落とす。
	EventTime *time.Time `json:"event_time,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	// RawEvent holds the original triggering event payload.  When encryption is
	// enabled on the AlertStore the value stored in the database is an
	// AES-256-GCM ciphertext encoded as "enc:<base64>"; callers receive the
	// decrypted JSON here.
	RawEvent json.RawMessage `json:"raw_event,omitempty"`
	// RawEventUnavailable explains why RawEvent is empty when the payload could
	// not be produced.
	//
	// **「生イベントが無いアラート」と「生イベントを出せなかったアラート」を
	// 同じ姿にしないための欄です。** 復号に失敗したことをログにだけ書くと、
	// アナリストの画面では鍵の設定ミスと「もともと生イベントの無い検知」が
	// 区別できません。空欄の理由は応答に載せます。
	RawEventUnavailable *string `json:"raw_event_unavailable,omitempty"`
	// TenantID is used as the encryption scope key.  It is not persisted as its
	// own column but is required when encryption is active.
	TenantID string `json:"-"`
}

// encryptedRawEventPrefix is prepended to the base64-encoded ciphertext so
// readers can distinguish encrypted values from plain-text JSON.
const encryptedRawEventPrefix = "enc:"

// IsEncryptedRawEvent reports whether a stored raw_event value is ciphertext.
func IsEncryptedRawEvent(stored string) bool {
	return strings.HasPrefix(stored, encryptedRawEventPrefix)
}

// encryptionTenant returns the tenant whose key scopes this alert's raw_event.
//
// **本番で `StoredAlert.TenantID` を設定する箇所は1つもありません。**
// （SaveAlert は、テナントを名乗らない書き手の行を端末のテナントに入れますが、
// それは行の tenant_id だけで、暗号化の範囲はここで決まるまま —— その ctx は
// テナントを持たないので平文になります。）
// テナントの出どころは ctx で、そこから `store.Connect` の PrepareConn が
// Postgres の `app.tenant_id` を設定し、`alerts.tenant_id` 列の DEFAULT が
// それを読みます。暗号化の範囲も同じ ctx から取ります —— **同じ出どころ
// なので、行の tenant_id と鍵のテナントは構造上ずれません。**
//
// これを `a.TenantID` だけで見ていたあいだ、encryptor を付けても
// 暗号化は一度も起きませんでした。単体テストはテナントを引数で渡して
// いたので緑のままでした。実際に DB に書いて確かめて出ました
// （alert_encryption_roundtrip_test.go）。
func encryptionTenant(ctx context.Context, a *StoredAlert) string {
	if a.TenantID != "" {
		return a.TenantID
	}
	return TenantFromContext(ctx)
}

// prepareRawEvent returns the value to be stored in the raw_event column.
// When an encryptor and a tenant are available the JSON payload is encrypted
// with AES-256-GCM and returned as "enc:<base64>".  Otherwise the raw JSON is
// returned unchanged.  A nil or empty RawEvent results in a nil return value
// (the column will be left NULL).
func (s *AlertStore) prepareRawEvent(ctx context.Context, a *StoredAlert) (*string, error) {
	if len(a.RawEvent) == 0 {
		return nil, nil
	}

	tenant := encryptionTenant(ctx, a)
	if s.encryptor == nil || tenant == "" {
		// No encryption configured — store as plain JSON string.
		plain := string(a.RawEvent)
		return &plain, nil
	}

	ciphertext, err := s.encryptor.Encrypt(ctx, tenant, []byte(a.RawEvent))
	if err != nil {
		return nil, fmt.Errorf("alertstore: encrypt raw_event for alert %s: %w", a.ID, err)
	}

	encoded := encryptedRawEventPrefix + base64.StdEncoding.EncodeToString(ciphertext)
	return &encoded, nil
}

// EncodeRawEvent は raw_event 列に入れる値を、この store と同じ規則（テナント鍵が
// あれば暗号化）で作る。AlertStore を通さずに alerts へ書く経路
// （detection.AlertPipeline）が、暗号化を有効にした環境で平文を残さないために使う。
//
// tenantID は**その行が入ったテナント**を渡すこと（読む側は行の tenant_id で復号する）。
// 空なら ctx のテナントに落ちる（prepareRawEvent と同じ）。
func (s *AlertStore) EncodeRawEvent(ctx context.Context, tenantID string, raw json.RawMessage) (*string, error) {
	return s.prepareRawEvent(ctx, &StoredAlert{TenantID: tenantID, RawEvent: raw})
}

// decodeRawEvent turns the stored column value back into JSON.
//
// 平文と暗号文が混在します。`enc:` が付いていないものは、暗号化を有効に
// する前に書かれた行で、そのまま JSON です。移行はしません —— 前置きの
// 有無で1行ずつ判断できるので、既存の行を書き換える理由がありません。
//
// **書き込み側より先に、こちらが入っている必要があります。** 以前ここは
// `enc:` が付いていたら代入しない、という書き方でした。暗号化を有効に
// した瞬間から、アナリストの画面は生イベントの無いアラートで埋まります
// —— このブランチがずっと追ってきた形そのものです。復号できないことと、
// 生イベントが無いことが、同じ姿になります。
func (s *AlertStore) decodeRawEvent(ctx context.Context, tenantID string, stored *string) (json.RawMessage, error) {
	return DecodeRawEvent(ctx, s.encryptor, tenantID, stored)
}

// DecodeRawEvent is the one place that knows how a stored raw_event is encoded.
//
// エクスポートも同じ規則で読む必要があります。前置きの判定を2箇所に
// 書くと、**片方だけ直したときに、書いたものが片方からは読めなくなります。**
// このブランチで「写しだけが正しくなる」形を何度も見たので、関数を1つに
// して両方から呼びます。
func DecodeRawEvent(ctx context.Context, enc *tenantcrypto.Encryptor, tenantID string, stored *string) (json.RawMessage, error) {
	s := &AlertStore{encryptor: enc}
	return s.decodeRawEventImpl(ctx, tenantID, stored)
}

func (s *AlertStore) decodeRawEventImpl(ctx context.Context, tenantID string, stored *string) (json.RawMessage, error) {
	if stored == nil || *stored == "" {
		return nil, nil
	}
	if !strings.HasPrefix(*stored, encryptedRawEventPrefix) {
		return json.RawMessage(*stored), nil
	}
	if s.encryptor == nil {
		return nil, fmt.Errorf("暗号化された raw_event ですが、encryptor が設定されていません")
	}
	if tenantID == "" {
		return nil, fmt.Errorf("暗号化された raw_event ですが、テナントが分かりません")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(
		strings.TrimPrefix(*stored, encryptedRawEventPrefix))
	if err != nil {
		return nil, fmt.Errorf("base64 を読めません: %w", err)
	}
	plain, err := s.encryptor.Decrypt(ctx, tenantID, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("復号できません: %w", err)
	}
	return json.RawMessage(plain), nil
}

// SaveAlert inserts a new alert.  If the AlertStore has an Encryptor configured
// and the alert carries a non-empty TenantID, the raw_event field is encrypted
// with AES-256-GCM before being written to the database.
func (s *AlertStore) SaveAlert(ctx context.Context, a *StoredAlert) error {
	// テナントを名乗らない書き手（検知エンジン・背景の仕事。WithSystemAccess）は、
	// 行を端末のテナントに入れる（段階 0。alert_tenant.go）。決めないと列の DEFAULT が
	// 'system' を既定テナントに読み替え、ほかのテナントの端末のアラートが既定テナントに
	// 入る。**テナントを持つ ctx（API の要求）は今までどおり** ctx のテナントに入れる。
	//
	// **暗号化の範囲は変えない**（prepareRawEvent は a.TenantID / ctx のまま）。暗号化
	// されるのは ctx にテナントがあるときだけで、そのときはここで上書きしないので、鍵と
	// 行の tenant_id はずれない。テナントの無い ctx は今までどおり平文で書く。
	rowTenant := a.TenantID
	if rowTenant == "" && a.AgentID != "" && TenantFromContext(ctx) == "" {
		tenant, lookupErr := LookupAgentTenant(ctx, s.pool, a.AgentID)
		if lookupErr != nil {
			slog.Warn("alertstore: 端末のテナントを引けません。既定のテナントに入れます",
				"agent_id", a.AgentID, "error", lookupErr)
		}
		rowTenant = tenant
	}

	rawEventVal, err := s.prepareRawEvent(ctx, a)
	if err != nil {
		// アラート自体は保存します。暗号化できないことを理由にアラートを
		// 落とす方が損が大きいためで、これは変えません。
		//
		// ただし、保存されたアラートには生イベントが付きません。開いた
		// 分析官が見るのは「生イベントの無いアラート」で、もともと生
		// イベントを持たない種類のアラートと区別が付きません。証拠が
		// 消えたことは数えます。
		metrics.BackgroundFailed("alert_raw_event", err,
			"生イベントを暗号化できないまま保存しました（証拠は付いていません）",
			"alert", a.ID)
		rawEventVal = nil
	}

	// agent_id is a uuid column. Agentless alerts — e.g. the cloud
	// suspicious-operation path, which keys off a cloud account, not an endpoint —
	// carry no agent, so AgentID is "". Binding "" to a uuid fails with SQLSTATE
	// 22P02 ("invalid input syntax for type uuid"), which silently drops the alert.
	// Bind NULL instead when there is no agent. (rule_id is already a *string that
	// the caller leaves nil for the same reason.)
	var agentIDArg any
	if a.AgentID != "" {
		agentIDArg = a.AgentID
	}

	_, err = s.pool.Exec(ctx, `
		INSERT INTO alerts (
			id, rule_id, agent_id, severity, status, title, description,
			mitre_technique, anomaly_score, raw_event, created_at, updated_at,
			ai_mitre_tags, event_ids, source, anomaly_source, event_time, tenant_id,
			rule_key
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::uuid[],
			COALESCE(NULLIF($15::TEXT, ''), 'custom'), NULLIF($16::TEXT, ''), $17,
			`+ExplicitTenantSQL("$18::text")+`,
			`+AlertRuleKeySQL("$19::text")+`)`,
		a.ID, a.RuleID, agentIDArg, a.Severity, a.Status, a.Title,
		a.Description, a.MITRETech, a.AnomalyScore, rawEventVal,
		a.CreatedAt, a.UpdatedAt, a.AIMITRETags, a.EventIDs, a.Source,
		a.AnomalySource, a.EventTime, rowTenant, ResolveAlertRuleKey(a.RuleKey, derefString(a.RuleID)),
	)
	if err != nil {
		return err
	}

	// Publish an AI investigation trigger for alerts that meet the configured
	// severity threshold.  The threshold is read from system_settings
	// (`ai_auto_investigate_threshold`) and defaults to 7 if unavailable.
	// Failures are non-fatal and only logged.
	if s.publisher != nil && a.Severity >= s.autoInvestigateThreshold(ctx) {
		if pubErr := s.publisher.Publish("edr.investigation.trigger", []byte(a.ID)); pubErr != nil {
			slog.Warn("alertstore: failed to publish investigation trigger",
				"alert_id", a.ID, "error", pubErr)
		}
	}
	return nil
}

// autoInvestigateThreshold reads the AI auto-investigation severity threshold
// from system_settings.  Falls back to 7 when the setting is missing or invalid.
//
// 呼び出し元はアラートの保存中です。設定を読めなかったからといって保存を
// 落とすのは、失う方が大きいので既定値で続けます。ただし黙ってはいけません。
// 閾値を4に設定していたテナントでは、この失敗のあいだ severity 4〜6 の
// アラートが自動調査に回りません。誰も設定を変えていないのに、設定が
// 効かなくなります。行が無いこと（＝未設定）とは分けて記録します。
func (s *AlertStore) autoInvestigateThreshold(ctx context.Context) int {
	const fallback = 7
	var raw []byte
	err := s.pool.QueryRow(ctx,
		`SELECT value FROM system_settings WHERE key = 'ai_auto_investigate_threshold'`).
		Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return fallback // 未設定。既定値は事実です。
	}
	if err != nil {
		metrics.BackgroundFailed("alert_auto_investigate", err,
			"alertstore: 自動調査の閾値を読めないまま既定値で続行しました", "fallback", fallback)
		return fallback
	}
	var v int
	if jsonErr := json.Unmarshal(raw, &v); jsonErr == nil && v >= 1 && v <= 10 {
		return v
	}
	return fallback
}

// occurrencesSQL counts how many times the alert `al` actually fired, counting
// the rows the deduplicator folded into it (alerts.merged_into, migrations 490/491).
//
// **数えるのは行ではなく、異なる証拠（event_ids）。** 同じ事象をビルトインと
// rules テーブルの 2 エンジンが 1 行ずつ鳴らし、二重エンジン統合が片方を畳む。
// 行を数えると停止 1 回が 2 回になる。dedup_count はまさにそれで、2026-09-25 の
// 実機検証ではウォッチドッグ停止 3 回に対し dedup_count は 3 前後（tick の間合い
// 次第）だった (#1256)。event_ids が同じ行は同じ事象として 1 回に数える。
//
// 証拠を持たない行（event_ids が NULL か空。event_id を運ばない古い取り込みや、
// 証拠を記録しない検知経路）は行ごとに 1 回と数える。取りこぼすより、多めに
// 出る方を選んでいる。
//
// 統合された後に open へ戻された行は数えない。merged_into が残っていても、
// その行は自分のカードとして一覧に出ているので、統合先の回数にも入れると
// 二重に数えることになる。
// 退役端末を含める理由: 親の行（`al`）は `buildAlertWhere` で既に退役端末を
// 除いている。ここは**その 1 件に統合された写し**を数える副問い合わせで、
// 全社の未対応を数えているのではない。
const occurrencesSQL = `(SELECT COUNT(DISTINCT o.k) FROM (
				SELECT COALESCE(NULLIF(al.event_ids, '{}')::text, al.id::text) AS k
				UNION ALL
				SELECT COALESCE(NULLIF(m.event_ids, '{}')::text, m.id::text)
				FROM alerts m WHERE m.merged_into = al.id AND m.status <> 'open'
			) o)`

// GetAlert retrieves a single alert with agent info.
func (s *AlertStore) GetAlert(ctx context.Context, id string) (*StoredAlert, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT
			al.id, al.rule_id, r.name, COALESCE(al.rule_key, ''),
			COALESCE(al.agent_id::text, ''), COALESCE(ag.hostname, ''),
			COALESCE(ag.os_type, ''),
			al.severity, al.status, al.title, al.description,
			al.mitre_technique, al.anomaly_score,
			al.ai_analyzed, al.ai_is_threat, al.ai_severity,
			al.ai_confidence, al.ai_threat_name, al.ai_summary,
			al.ai_report, al.ai_attack_chain, al.ai_mitre_tags, al.tags,
			al.assigned_to, u.full_name, al.resolved_at, al.created_at, al.updated_at,
			al.event_time, `+occurrencesSQL+`,
			al.tenant_id
		FROM alerts al
		LEFT JOIN agents ag ON ag.id = al.agent_id
		LEFT JOIN rules r ON r.id = al.rule_id
		LEFT JOIN users u ON u.id = al.assigned_to::uuid
		WHERE al.id = $1`, id)

	a, err := scanAlert(row)
	if err != nil {
		return nil, err
	}

	var rawEventStr *string
	readErr := s.pool.QueryRow(ctx,
		`SELECT raw_event FROM alerts WHERE id = $1`, id).Scan(&rawEventStr)
	// 復号の範囲は**行が記録しているテナント**です。ctx のテナントではなく。
	// 背景ジョブのようにテナントを持たない経路から読んでも、行が自分の
	// テナントを覚えているので復号できます。ctx を見ていると、
	// そこから読んだ瞬間に「復号できませんでした」になります。
	a.RawEvent, a.RawEventUnavailable = s.rawEventOrNote(ctx, id, a.TenantID, rawEventStr, readErr)
	return a, nil
}

// rawEventOrNote returns the alert's raw event, or a note saying why it is not
// there.  Exactly one of the two is ever non-empty.
//
// 生イベントを出せないことは、アラート全体を返さない理由にはなりません
// —— 検知そのものは事実だからです。一方で、黙って落とすと「もともと生
// イベントの無い検知」と見分けがつきません。**読めなかった・復号でき
// なかったことは、ログではなく応答に載せます。**
//
// クエリはここでは打ちません。呼び出し側が読んだ結果と、その失敗を
// そのまま受け取ります。DB を用意せずに、この判断だけを試せるように
// するためです（raw_event_note_test.go）。
func (s *AlertStore) rawEventOrNote(
	ctx context.Context, alertID, tenantID string, stored *string, readErr error,
) (json.RawMessage, *string) {
	if readErr != nil {
		return nil, rawEventNote(alertID, "生イベントを読み出せませんでした", readErr)
	}
	raw, err := s.decodeRawEvent(ctx, tenantID, stored)
	if err != nil {
		return nil, rawEventNote(alertID, "生イベントを復号できませんでした", err)
	}
	return raw, nil
}

// rawEventNote records the failure and returns the text shown in its place.
//
// 詳細（鍵の不一致、DB のエラー）はログに残し、応答には「出せなかった」
// ことだけを載せます。内部のエラー文をそのまま画面に出す必要はありません。
func rawEventNote(alertID, what string, err error) *string {
	slog.Error("alertstore: "+what+"。このアラートは生イベント無しで返ります",
		"alert", alertID, "error", err)
	return &what
}

// UpdateAlert updates mutable alert fields.
func (s *AlertStore) UpdateAlert(ctx context.Context, id string, status *string, analysis *AIAnalysisUpdate, assignedTo ...*string) error {
	// Capture previous status BEFORE the update so history tracking is accurate.
	// **読めなかった空文字は、履歴に「何から変わったか」の嘘を残します。**
	// 行が無いのは別（そのアラートが無いだけ）なので、そこは通します。
	var prevStatus string
	if status != nil {
		if err := s.pool.QueryRow(ctx, "SELECT status FROM alerts WHERE id = $1", id).
			Scan(&prevStatus); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("変更前の状態を読めません: %w", err)
		}
	}

	sets := []string{"updated_at = NOW()"}
	args := []interface{}{id}
	i := 2

	if status != nil {
		sets = append(sets, fmt.Sprintf("status = $%d", i))
		args = append(args, *status)
		i++
	}

	if len(assignedTo) > 0 && assignedTo[0] != nil {
		if *assignedTo[0] == "" {
			// 空文字 = 割り当て解除 → NULL
			sets = append(sets, "assigned_to = NULL")
		} else {
			sets = append(sets, fmt.Sprintf("assigned_to = $%d", i))
			args = append(args, *assignedTo[0])
			i++
		}
	}

	if analysis != nil {
		sets = append(sets,
			"ai_analyzed = true",
			fmt.Sprintf("ai_is_threat = $%d", i),
			fmt.Sprintf("ai_severity = $%d", i+1),
			fmt.Sprintf("ai_confidence = $%d", i+2),
			fmt.Sprintf("ai_threat_name = $%d", i+3),
			fmt.Sprintf("ai_summary = $%d", i+4),
			fmt.Sprintf("ai_report = $%d", i+5),
			fmt.Sprintf("ai_attack_chain = $%d", i+6),
			fmt.Sprintf("ai_mitre_tags = $%d", i+7),
		)
		args = append(args,
			analysis.IsThreat, analysis.Severity, analysis.Confidence,
			analysis.ThreatName, analysis.Summary, analysis.Report,
			analysis.AttackChain, analysis.MITRETags,
		)
		//lint:ignore SA4006 最後の絞り込みなので i は読まれない。消すと次に足す人が番号を 1 つ飛ばす
		i += 8
	}

	query := fmt.Sprintf(
		"UPDATE alerts SET %s WHERE id = $1",
		strings.Join(sets, ", "),
	)

	// **状態の変更と、その履歴は1つの変更です。**
	//
	// 履歴の INSERT だけ `_, _ =` で捨てていました。**MTTD/MTTR は
	// `alert_status_changes` から出ます** —— 落ちた分だけ対応時間が
	// 実際より短く出て、しかもそれは行が「無い」のと見分けがつきません。
	// 状態だけ変わって履歴が無い、を残さないよう同じ transaction に
	// 入れます。
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return err
	}

	// Record status change for MTTD/MTTR tracking.
	//
	// **更新した行が無ければ履歴も書きません。** alert_status_changes は
	// テナント列も RLS も持たないので、他テナントのアラートの UUID を渡すと、
	// alerts の UPDATE は RLS で 0 行になるのに、その ID の「状態変更」だけが
	// 残っていました（相手の MTTR が狂う）。親のテナントは handler が先に
	// 確かめますが、ここでも 0 行なら子を書かない。
	if status != nil && prevStatus != *status && tag.RowsAffected() > 0 {
		changedBy := "system"
		if len(assignedTo) > 0 && assignedTo[0] != nil {
			changedBy = *assignedTo[0]
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO alert_status_changes (alert_id, from_status, to_status, changed_by)
			VALUES ($1::uuid, $2, $3, $4)`,
			id, prevStatus, *status, changedBy,
		); err != nil {
			return fmt.Errorf("状態変更の履歴を残せませんでした（MTTR が実際より短く出ます）: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// AIAnalysisUpdate contains the AI analysis fields to persist.
type AIAnalysisUpdate struct {
	IsThreat    bool
	Severity    int
	Confidence  float64
	ThreatName  string
	Summary     string
	Report      string
	AttackChain []string
	MITRETags   []string
}

// ListAlerts returns alerts with pagination and filtering.
func (s *AlertStore) ListAlerts(ctx context.Context, filter AlertFilter) ([]*StoredAlert, int, error) {
	where, args := buildAlertWhere(filter)
	countQuery := "SELECT COUNT(*) FROM alerts al " + where
	// COALESCE の対象は StoredAlert 側が非ポインタ (AgentID/Hostname/OS はいずれも
	// string) の3列。alerts.agent_id は NULL 可で、エンドポイント由来でないアラート
	// (MDM デバイスの長期未報告など) は NULL で入る。さらに LEFT JOIN agents は
	// 該当エージェントが削除済みなら hostname/os_type を NULL にする。
	// NULL をそのまま string にスキャンすると Scan がエラーになり、pgx v5 は
	// エラー時に結果セットを fatal 化して閉じるため、以降の行が丸ごと消える
	// (下のループ参照)。SQL 側で潰しておくのが最も確実。
	listQuery := `
		SELECT
			al.id, al.rule_id, r.name, COALESCE(al.rule_key, ''),
			COALESCE(al.agent_id::text, ''), COALESCE(ag.hostname, ''),
			COALESCE(ag.os_type, ''),
			al.severity, al.status, al.title, al.description,
			al.mitre_technique, al.anomaly_score,
			al.ai_analyzed, al.ai_is_threat, al.ai_severity,
			al.ai_confidence, al.ai_threat_name, al.ai_summary,
			al.ai_report, al.ai_attack_chain, al.ai_mitre_tags, al.tags,
			al.assigned_to, u.full_name,
			(SELECT COUNT(*) FROM alert_comments ac WHERE ac.alert_id = al.id) AS comment_count,
			al.resolved_at, al.created_at, al.updated_at, al.event_time,
			` + occurrencesSQL + `
		FROM alerts al
		LEFT JOIN agents ag ON ag.id = al.agent_id
		LEFT JOIN rules r ON r.id = al.rule_id
		LEFT JOIN users u ON u.id = al.assigned_to::uuid
		` + where + `
		` + alertOrderBy(filter) + `
		LIMIT $` + fmt.Sprintf("%d", len(args)+1) +
		` OFFSET $` + fmt.Sprintf("%d", len(args)+2)

	var total int
	if err := s.pool.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	args = append(args, filter.Limit, filter.Offset)
	rows, err := s.pool.Query(ctx, listQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var alerts []*StoredAlert
	for rows.Next() {
		var a StoredAlert

		var tagsRaw []byte
		// ai_mitre_tags と ai_attack_chain はどちらも TEXT[] です。[]string に
		// そのまま読みます。
		//
		// ai_attack_chain は []byte で受けて json.Unmarshal していました。
		// **列が NULL のあいだは動きます。** 値が入った瞬間に pgx が
		// `cannot scan _text into *[]uint8` を返し、Scan が失敗して
		// **一覧が0件で返ります**（この関数は err を rows.Err() 経由で
		// 上げるので、画面には「アラートが1件もありません」ではなく
		// エラーが出ます）。GetAlert 側は詳細が開けなくなります。
		// alert_ai_arrays_test.go が両方を留めています。
		err := rows.Scan(
			&a.ID, &a.RuleID, &a.RuleName, &a.RuleKey, &a.AgentID, &a.Hostname, &a.OS,
			&a.Severity, &a.Status, &a.Title, &a.Description,
			&a.MITRETech, &a.AnomalyScore,
			&a.AIAnalyzed, &a.AIIsThreat, &a.AISeverity,
			&a.AIConfidence, &a.AIThreatName, &a.AISummary,
			&a.AIReport, &a.AIAttackChain, &a.AIMITRETags, &tagsRaw,
			&a.AssignedTo, &a.AssignedToName, &a.CommentCount,
			&a.ResolvedAt, &a.CreatedAt, &a.UpdatedAt, &a.EventTime,
			&a.Occurrences,
		)
		if err != nil {
			continue
		}
		a.Tags = decodeTags(a.ID, tagsRaw)
		alerts = append(alerts, &a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	return alerts, total, nil
}

// alertStatsQuery は AlertStats の文です。
//
// ★**この文が読む列は、索引 idx_alerts_stats_cover（migration 589）に全部
// 載っていること。** 載っていれば Index Only Scan で答え、alerts のヒープ
// （検証 EC2 で 1.2 GB）を読みません。1 列でも外れると、プランナは黙って
// 表を全部読む形に戻ります —— 遅くなるだけで何も赤くならないので、
// alert_stats_plan_test.go が計画の形を見ています。
//
// 読む列: created_at / status / severity（鍵）、agent_id（退役端末を除く
// NOT EXISTS）、tenant_id（edr_app で読むと RLS の述語が足される）。
// 2026-11-20 に agent_id を足したとき（#2040）索引を直さなかったので、
// 12-10 の検証 EC2 では 1 回 37.7 秒（冷えた状態）・alerts の読みの 83% に
// なっていました（台帳 P4-39 ③）。
const alertStatsQuery = `
		SELECT
			COUNT(*)                                         AS total_count,
			COUNT(*) FILTER (WHERE status = 'open')          AS open_count,
			COUNT(*) FILTER (WHERE status = 'investigating') AS investigating_count,
			COUNT(*) FILTER (WHERE status = 'resolved')      AS resolved_count,
			COUNT(*) FILTER (WHERE status = 'false_positive') AS fp_count,
			COUNT(*) FILTER (WHERE status = 'auto_resolved')  AS auto_resolved_count,
			COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours') AS today_count,
			severity,
			COUNT(*) AS sev_count
		FROM alerts al
		WHERE ` + agentstatus.AlertNotOfGoneAgentSQL + `
		GROUP BY ROLLUP(severity)
	`

// AlertStats returns aggregated alert statistics for the dashboard.
func (s *AlertStore) AlertStats(ctx context.Context) (*AlertStatSummary, error) {
	// total は列挙した状態の足し算にしない。
	//
	// 以前は open + investigating + resolved + false_positive を合計していた。
	// alerts.status には **`auto_resolved` もある**（stale_alert_closer /
	// agent_health_alerter / degraded_sensor_recovery が書く）。合計に入って
	// いないので、コンソールの総数はその分だけ黙って少なかった。検証環境の実測
	// (2026-09-03) では 797,729 件中 161,377 件が auto_resolved で、
	// **総数が 20% 過少**だった。
	//
	// 状態が増えるたびに足し算を直す形は、直し忘れが数字の欠落として現れ、
	// しかも数字は「もっともらしい」ままなので気づけない。COUNT(*) なら
	// 新しい状態が増えても総数は自動的に正しい。
	rows, err := s.pool.Query(ctx, alertStatsQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats := &AlertStatSummary{
		BySeverity: make(map[int]int),
	}

	for rows.Next() {
		var total, open, investigating, resolved, fp, autoResolved, today int
		var sev *int
		var sevCount int
		if err := rows.Scan(&total, &open, &investigating, &resolved, &fp, &autoResolved, &today, &sev, &sevCount); err != nil {
			continue
		}
		if sev == nil {
			stats.Open = open
			stats.Investigating = investigating
			stats.Resolved = resolved
			stats.FalsePositive = fp
			stats.AutoResolved = autoResolved
			stats.TodayCount = today
			stats.Total = total
		} else {
			stats.BySeverity[*sev] = sevCount
		}
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return stats, nil
}

// AlertStatSummary aggregates alert counts.
type AlertStatSummary struct {
	Total         int `json:"total"`
	Open          int `json:"open"`
	Investigating int `json:"investigating"`
	Resolved      int `json:"resolved"`
	FalsePositive int `json:"false_positive"`
	// AutoResolved は自動クローズ（stale_alert_closer 等）で閉じた分。
	// resolved とは別に持つ。人が閉じた件数と混ぜると SOC の処理実績が
	// 実態より多く見える。
	AutoResolved int         `json:"auto_resolved"`
	TodayCount   int         `json:"today_count"`
	BySeverity   map[int]int `json:"by_severity"`
}

// AlertFilter defines list query filters.
type AlertFilter struct {
	Status string
	// Statuses は複数の状態のどれか（`al.status = ANY(...)`）。Status と
	// 両方あれば両方が掛かる（AND）。値の検査は呼び手がする（トリアージ画面の
	// 複数選択。見直し B1）。
	Statuses []string
	AgentID  string
	RuleID   string
	// RuleKey は alerts.rule_key の完全一致（rule:… / builtin:… / detector:…）。
	RuleKey        string
	Severity       int
	SeverityMax    int
	Search         string
	MITRETech      string
	FromTime       *time.Time
	ToTime         *time.Time
	AIInvestigated bool // true → only alerts with a persisted ai_summary
	// SortBy は並べ替えの列（AlertSortColumns のどれか。空は created_at）。
	// SQL に**値を埋めない** —— alertOrderBy が決め打ちの文字列から選ぶ。
	SortBy  string
	SortAsc bool
	Limit   int
	Offset  int
}

// AlertSortColumns は一覧の並べ替えに受ける列。
//
// 索引で答えられる列だけにしている（alerts は検証 EC2 で 80 万行を超えるので、
// 索引の無い列で並べると全件を並べ替える）。created_at は昇順・降順とも
// created_at の索引を前から／後ろから読める。
//
// ★**severity は受けない。** 「重大度の高い順 → 新しい順」を答える索引
// idx_alerts_severity_created は migration 596 が「使う文が無い」として
// 書き込みの重さ（HOT 2%）を理由に落としている。並べ替えのために戻すなら、
// 596 の判断（55 MB・全更新で書き換え）と引き換えになる。重大度は帯の
// 絞り込み（severity / severity_max）で選べる。タイトル・担当者・端末名も
// 索引が無いので受けない（見直し B1）。
var AlertSortColumns = []string{"created_at"}

// IsAlertSortColumn reports whether col is accepted by ListAlerts.
func IsAlertSortColumn(col string) bool {
	for _, c := range AlertSortColumns {
		if c == col {
			return true
		}
	}
	return false
}

// alertOrderBy は ORDER BY 句を返す。列名は利用者の値から組まず、決め打ちの
// 文字列から選ぶ。知らない列は既定（作成日時の新しい順）。
//
// id まで並べるのは、同じ時刻の行がページの境目で抜けたり二度出たりしないように
// するため（list_paging_ties_test.go）。created_at の索引は同点の中だけの並べ替え
// （Incremental Sort）でそのまま使える。
func alertOrderBy(f AlertFilter) string {
	if f.SortAsc {
		return "ORDER BY al.created_at ASC, al.id"
	}
	return "ORDER BY al.created_at DESC, al.id"
}

// TopAgent holds per-agent alert aggregation for the dashboard.
type TopAgent struct {
	AgentID     string `json:"agent_id"`
	Hostname    string `json:"hostname"`
	AlertCount  int    `json:"alert_count"`
	MaxSeverity int    `json:"max_severity"`
}

// TopThreatenedAgents returns the top N agents by alert count over the past 7 days.
func (s *AlertStore) TopThreatenedAgents(ctx context.Context, limit int) ([]TopAgent, error) {
	rows, err := s.pool.Query(ctx, `
		-- agent_id は NULL 可 (エンドポイントを持たないアラート — MDM デバイスや
		-- クラウド操作由来など)。TopAgent.AgentID / Hostname は非ポインタの string
		-- なので NULL のままだと Scan が落ち、pgx が結果セットを閉じて以降の行が
		-- 丸ごと消える。ListAlerts と同じ理由で SQL 側で潰す。
		-- hostname 側は「エージェント行が無い」と「agent_id 自体が NULL」の二段。
		SELECT COALESCE(al.agent_id::text, ''),
		       COALESCE(ag.hostname, al.agent_id::text, '(エージェント無し)') AS hostname,
		       COUNT(*)                            AS alert_count,
		       MAX(al.severity)                    AS max_severity
		FROM alerts al
		LEFT JOIN agents ag ON ag.id = al.agent_id
		WHERE al.created_at >= NOW() - INTERVAL '7 days'
		GROUP BY al.agent_id, ag.hostname
		ORDER BY alert_count DESC, max_severity DESC
		LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var agents []TopAgent
	for rows.Next() {
		var a TopAgent
		if err := rows.Scan(&a.AgentID, &a.Hostname, &a.AlertCount, &a.MaxSeverity); err != nil {
			continue
		}
		agents = append(agents, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return agents, nil
}

// RelatedAlert is a lightweight alert summary for correlation views.
type RelatedAlert struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Severity  int       `json:"severity"`
	Status    string    `json:"status"`
	Hostname  string    `json:"hostname"`
	RuleName  string    `json:"rule_name"`
	MITRETech string    `json:"mitre_technique"`
	CreatedAt time.Time `json:"created_at"`
	Reason    string    `json:"reason"` // why it's related: "same_host" | "same_rule" | "same_mitre"
}

// GetRelated returns alerts correlated with the given alert by shared host, rule, or MITRE technique
// within the past 7 days, excluding the alert itself.
func (s *AlertStore) GetRelated(ctx context.Context, alertID string, limit int) ([]*RelatedAlert, error) {
	rows, err := s.pool.Query(ctx, `
		WITH base AS (
			SELECT agent_id, rule_id, mitre_technique
			FROM alerts WHERE id = $1
		)
		SELECT DISTINCT al.id,
			al.title,
			al.severity,
			al.status,
			-- 二段の COALESCE だけでは足りない: agent_id 自体が NULL なら両方 NULL に
			-- なり、非ポインタの RelatedAlert.Hostname へのスキャンが落ちる
			-- (TopThreatenedAgents で実際に踏んだ)。リテラルで必ず終端させる。
			COALESCE(ag.hostname, al.agent_id::text, '(エージェント無し)') AS hostname,
			COALESCE(r.name, '') AS rule_name,
			COALESCE(al.mitre_technique, '') AS mitre_technique,
			al.created_at,
			CASE
				WHEN al.agent_id    = base.agent_id        THEN 'same_host'
				WHEN al.rule_id     = base.rule_id         THEN 'same_rule'
				WHEN al.mitre_technique IS NOT NULL
				  AND al.mitre_technique = base.mitre_technique THEN 'same_mitre'
				ELSE 'related'
			END AS reason
		FROM alerts al
		CROSS JOIN base
		LEFT JOIN agents ag ON ag.id = al.agent_id
		LEFT JOIN rules  r  ON r.id  = al.rule_id
		WHERE al.id != $1
		  AND al.created_at >= NOW() - INTERVAL '7 days'
		  AND al.status != 'false_positive'
		  AND (
			al.agent_id = base.agent_id
			OR (base.rule_id IS NOT NULL AND al.rule_id = base.rule_id)
			OR (base.mitre_technique IS NOT NULL AND al.mitre_technique = base.mitre_technique)
		  )
		ORDER BY al.created_at DESC
		LIMIT $2`,
		alertID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var related []*RelatedAlert
	for rows.Next() {
		r := &RelatedAlert{}
		if err := rows.Scan(&r.ID, &r.Title, &r.Severity, &r.Status, &r.Hostname, &r.RuleName, &r.MITRETech, &r.CreatedAt, &r.Reason); err != nil {
			continue
		}
		related = append(related, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if related == nil {
		related = []*RelatedAlert{}
	}
	return related, nil
}

// AlertCountInWindow returns number of alerts created in [NOW-fromHours, NOW-toHours].
func (s *AlertStore) AlertCountInWindow(ctx context.Context, fromHours, toHours int) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM alerts
		WHERE created_at >= NOW() - $1::interval
		  AND created_at <  NOW() - $2::interval`,
		fmt.Sprintf("%d hours", fromHours),
		fmt.Sprintf("%d hours", toHours),
	).Scan(&count)
	return count, err
}

// AlertTimelineBucket represents hourly alert counts.
type AlertTimelineBucket struct {
	Bucket time.Time
	Count  int
}

// AlertTimeline returns hourly alert counts for the past N hours.
func (s *AlertStore) AlertTimeline(ctx context.Context, hours int) ([]AlertTimelineBucket, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT date_trunc('hour', created_at) AS bucket, COUNT(*) AS cnt
		FROM alerts
		WHERE created_at >= NOW() - $1::interval
		GROUP BY bucket
		ORDER BY bucket ASC`,
		fmt.Sprintf("%d hours", hours),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var buckets []AlertTimelineBucket
	for rows.Next() {
		var b AlertTimelineBucket
		if err := rows.Scan(&b.Bucket, &b.Count); err != nil {
			continue
		}
		buckets = append(buckets, b)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return buckets, nil
}

// GetAlertHistory returns recent alert summaries for an agent (used by AI context).
func (s *AlertStore) GetAlertHistory(ctx context.Context, agentID string, days int) ([]AlertSummaryRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT title, severity, created_at, status
		FROM alerts
		WHERE agent_id = $1 AND created_at >= NOW() - $2::interval
		ORDER BY created_at DESC
		LIMIT 20`,
		agentID, fmt.Sprintf("%d days", days),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []AlertSummaryRow
	for rows.Next() {
		var r AlertSummaryRow
		if err := rows.Scan(&r.Title, &r.Severity, &r.CreatedAt, &r.Status); err != nil {
			continue
		}
		result = append(result, r)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

type AlertSummaryRow struct {
	Title     string
	Severity  int
	CreatedAt time.Time
	Status    string
}

// SaveResponseAction logs a response action.
func (s *AlertStore) SaveResponseAction(ctx context.Context, action *ResponseActionRow) error {
	// success は status_text から導出される生成列なので直接書けない
	// (migration 379)。呼び出し側の bool を語彙に写す。
	status := StatusSuccess
	if !action.Success {
		status = StatusFailure
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO response_actions (
			id, alert_id, agent_id, action_type, target,
			reason, executed_by, status_text, error_msg, executed_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		action.ID, action.AlertID, action.AgentID, action.ActionType,
		action.Target, action.Reason, action.ExecutedBy,
		status, action.ErrorMsg, action.ExecutedAt,
	)
	return err
}

type ResponseActionRow struct {
	ID         string
	AlertID    *string
	AgentID    string
	ActionType string
	Target     *string
	Reason     *string
	ExecutedBy string
	Success    bool
	ErrorMsg   *string
	ExecutedAt time.Time
}

// AddComment persists a comment on an alert.
func (s *AlertStore) AddComment(ctx context.Context, alertID, userID, content string) (string, time.Time, error) {
	var id string
	var createdAt time.Time
	err := s.pool.QueryRow(ctx, `
		INSERT INTO alert_comments (alert_id, user_id, content)
		VALUES ($1, $2::uuid, $3)
		RETURNING id, created_at`,
		alertID, userID, content,
	).Scan(&id, &createdAt)
	return id, createdAt, err
}

// ListComments retrieves comments for an alert ordered by creation time.
func (s *AlertStore) ListComments(ctx context.Context, alertID string) ([]AlertComment, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT ac.id, ac.alert_id, COALESCE(ac.user_id::text, ''),
		       COALESCE(u.full_name, ac.user_id::text, 'Unknown'), ac.content, ac.created_at
		FROM alert_comments ac
		LEFT JOIN users u ON u.id = ac.user_id
		WHERE ac.alert_id = $1
		ORDER BY ac.created_at ASC`,
		alertID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var comments []AlertComment
	for rows.Next() {
		var cm AlertComment
		if err := rows.Scan(&cm.ID, &cm.AlertID, &cm.UserID, &cm.UserName, &cm.Content, &cm.CreatedAt); err != nil {
			continue
		}
		comments = append(comments, cm)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return comments, nil
}

type AlertComment struct {
	ID        string    `json:"id"`
	AlertID   string    `json:"alert_id"`
	UserID    string    `json:"user_id"`
	UserName  string    `json:"user_name"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// ─── Helpers ──────────────────────────────────────────────────

// decodeTags turns the alerts.tags JSONB array into a slice, never nil.
//
// It is decoded from raw bytes rather than scanned straight into []string so a
// malformed value cannot fail the whole Scan. In ListAlerts a Scan error skips
// the row, which would silently drop an alert from the console because of a
// label somebody applied to it.
func decodeTags(alertID string, raw []byte) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var tags []string
	if err := json.Unmarshal(raw, &tags); err != nil {
		slog.Warn("tags JSONの解析に失敗しました", "alert_id", alertID, "error", err)
		return []string{}
	}
	if tags == nil {
		return []string{}
	}
	return tags
}

func scanAlert(row pgx.Row) (*StoredAlert, error) {
	var a StoredAlert
	var tagsRaw []byte
	var tenantID *string

	err := row.Scan(
		&a.ID, &a.RuleID, &a.RuleName, &a.RuleKey, &a.AgentID, &a.Hostname, &a.OS,
		&a.Severity, &a.Status, &a.Title, &a.Description,
		&a.MITRETech, &a.AnomalyScore,
		&a.AIAnalyzed, &a.AIIsThreat, &a.AISeverity,
		&a.AIConfidence, &a.AIThreatName, &a.AISummary,
		&a.AIReport, &a.AIAttackChain, &a.AIMITRETags, &tagsRaw,
		&a.AssignedTo, &a.AssignedToName, &a.ResolvedAt, &a.CreatedAt, &a.UpdatedAt,
		&a.EventTime, &a.Occurrences,
		&tenantID,
	)
	if err != nil {
		return nil, err
	}
	// tenant_id は raw_event の復号に使う鍵の範囲です。読まないと、
	// **暗号化されたアラートは1件も復号できません。**
	if tenantID != nil {
		a.TenantID = *tenantID
	}

	a.Tags = decodeTags(a.ID, tagsRaw)

	return &a, nil
}

func buildAlertWhere(f AlertFilter) (string, []interface{}) {
	var conditions []string
	var args []interface{}
	i := 1

	// **退役端末のアラートは一覧にも件数にも出さない。**
	//
	// ここに置くのは、`ListAlerts` が**一覧と件数で別の FROM を書く**ため。
	// 一覧は `LEFT JOIN agents` するが件数は `FROM alerts al` だけなので、
	// 片方にだけ足すと**一覧 9 件・件数 11 件**のような食い違いになる
	// （`agentstatus.NotGoneSQL` の注記が同じ事故を記録している）。
	//
	// 実測 (2026-11-20、検証 EC2): 退役端末に紐づく open が 11,463 件あり、
	// **全部が画面の「未対応」に数えられていた**。
	conditions = append(conditions, agentstatus.AlertNotOfGoneAgentSQL)

	if f.Status != "" {
		conditions = append(conditions, fmt.Sprintf("al.status = $%d", i))
		args = append(args, f.Status)
		i++
	}
	if len(f.Statuses) > 0 {
		conditions = append(conditions, fmt.Sprintf("al.status = ANY($%d)", i))
		args = append(args, f.Statuses)
		i++
	}
	if f.AgentID != "" {
		conditions = append(conditions, fmt.Sprintf("al.agent_id = $%d", i))
		args = append(args, f.AgentID)
		i++
	}
	if f.RuleID != "" {
		conditions = append(conditions, fmt.Sprintf("al.rule_id = $%d", i))
		args = append(args, f.RuleID)
		i++
	}
	if f.RuleKey != "" {
		conditions = append(conditions, fmt.Sprintf("al.rule_key = $%d", i))
		args = append(args, f.RuleKey)
		i++
	}
	if f.Severity > 0 {
		conditions = append(conditions, fmt.Sprintf("al.severity >= $%d", i))
		args = append(args, f.Severity)
		i++
	}
	if f.SeverityMax > 0 {
		conditions = append(conditions, fmt.Sprintf("al.severity <= $%d", i))
		args = append(args, f.SeverityMax)
		i++
	}
	if f.Search != "" {
		conditions = append(conditions, fmt.Sprintf(
			"(al.title ILIKE $%d OR al.description ILIKE $%d OR EXISTS (SELECT 1 FROM agents _ag WHERE _ag.id = al.agent_id AND _ag.hostname ILIKE $%d))", i, i, i,
		))
		args = append(args, "%"+f.Search+"%")
		i++
	}
	if f.MITRETech != "" {
		// Match rule-based technique OR any AI-mapped technique in the array
		conditions = append(conditions, fmt.Sprintf(
			"(al.mitre_technique ILIKE $%d OR EXISTS (SELECT 1 FROM unnest(COALESCE(al.ai_mitre_tags, '{}')) _t WHERE _t ILIKE $%d))",
			i, i,
		))
		args = append(args, f.MITRETech+"%")
		i++
	}
	if f.FromTime != nil {
		conditions = append(conditions, fmt.Sprintf("al.created_at >= $%d", i))
		args = append(args, *f.FromTime)
		i++
	}
	if f.ToTime != nil {
		conditions = append(conditions, fmt.Sprintf("al.created_at <= $%d", i))
		args = append(args, *f.ToTime)
		//lint:ignore SA4006 最後の絞り込みなので i は読まれない。消すと次に足す人が番号を 1 つ飛ばす
		i++
	}
	if f.AIInvestigated {
		// Only alerts that have a persisted AI investigation summary.
		conditions = append(conditions, "al.ai_summary IS NOT NULL AND al.ai_summary <> ''")
	}

	if len(conditions) == 0 {
		return "", args
	}
	return "WHERE " + strings.Join(conditions, " AND "), args
}

// UEBAAlertRow is one alert replayed into the UEBA scorer at boot.
type UEBAAlertRow struct {
	AgentID   string
	Title     string
	MITRETech string
	CreatedAt time.Time
}

// UEBAWarmUpRows returns the alerts that fed the UEBA profile inside the window,
// oldest first, so a restarted detection process can rebuild its in-memory state.
//
// 絞り込みの理由:
//
//	anomaly_source = 'ueba' … enrichAnomalyScore を通った行だけ。頻度異常
//	  (zscore) はプロファイルを更新していないので、混ぜると実際より高くなる。
//	source <> 'ueba' … UEBA 自身が出したアラート
//	  (「行動リスクが高水準」) は入力ではなく**出力**。足すと二重に数える。
//	agent_id IS NOT NULL … クラウド由来などの端末なしアラートは対象外。
func (s *AlertStore) UEBAWarmUpRows(ctx context.Context, since time.Time) ([]UEBAAlertRow, error) {
	return s.uebaRows(ctx, since, "")
}

// UEBARowsForTenant は UEBAWarmUpRows と同じ行を、tenantID のアラートだけに
// 絞って返す。api の /admin/ml/ueba-scores が、要求者のテナントの点数を
// その場で作り直すのに使う（detection の記憶は読まない。2 レプリカで別々に
// 持っていて、再起動で消えるため）。tenantID が空なら uuid に変換できずに
// エラーになり、全テナントの行には戻らない。
func (s *AlertStore) UEBARowsForTenant(ctx context.Context, tenantID string, since time.Time) ([]UEBAAlertRow, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("ueba rows: テナントが指定されていません")
	}
	return s.uebaRows(ctx, since, tenantID)
}

func (s *AlertStore) uebaRows(ctx context.Context, since time.Time, tenantID string) ([]UEBAAlertRow, error) {
	q := `
		SELECT agent_id::text, title, COALESCE(mitre_technique, ''), created_at
		FROM alerts
		WHERE anomaly_source = 'ueba'
		  AND source <> 'ueba'
		  AND agent_id IS NOT NULL
		  AND created_at >= $1`
	args := []any{since}
	if tenantID != "" {
		q += `
		  AND tenant_id = $2::uuid`
		args = append(args, tenantID)
	}
	rows, err := s.pool.Query(ctx, q+`
		ORDER BY created_at`, args...)
	if err != nil {
		return nil, fmt.Errorf("ueba warm-up rows: %w", err)
	}
	defer rows.Close()

	out := []UEBAAlertRow{}
	for rows.Next() {
		var r UEBAAlertRow
		if err := rows.Scan(&r.AgentID, &r.Title, &r.MITRETech, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
