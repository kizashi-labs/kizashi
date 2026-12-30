package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditLog represents a single admin/mutation action.
type AuditLog struct {
	ID         string                 `json:"id"`
	Timestamp  time.Time              `json:"timestamp"`
	UserID     string                 `json:"user_id"`
	UserEmail  string                 `json:"user_email"`
	Action     string                 `json:"action"`
	ResourceID string                 `json:"resource_id,omitempty"`
	IPAddress  string                 `json:"ip_address,omitempty"`
	StatusCode int                    `json:"status_code"`
	Details    map[string]interface{} `json:"details,omitempty"`
	// TenantID は行のテナント（migration 539）。空なら UserID の利用者のテナントを
	// 書き込み時に引く。どちらも分からない行（失敗したログイン・システムの操作）は
	// NULL のまま —— 運用者にだけ見える。応答には出さない。
	TenantID string `json:"-"`
}

// AuditStore handles audit log DB operations.
type AuditStore struct {
	pool *pgxpool.Pool
}

func NewAuditStore(db *DB) *AuditStore {
	return &AuditStore{pool: db.Pool()}
}

// Insert persists an audit log entry (non-blocking; caller may use a goroutine).
func (s *AuditStore) Insert(ctx context.Context, entry *AuditLog) error {
	return insertAuditLog(ctx, s.pool, entry)
}

// auditExecer is what insertAuditLog needs: a pool or a transaction.
type auditExecer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// AuditText は、監査の列に書く文字列から、PostgreSQL が断るバイトを無くす。
//
// ★**不正な UTF-8 と NUL が 1 バイトでもあると INSERT ごと断られ、監査の行が
// 丸ごと欠ける。** 操作は成功しているので、送り手は User-Agent に 0xFF を 1 つ
// 入れるだけで自分の操作を監査に残さずに済んだ。
//
// 証跡なので捨てずに、`\xff` の形で読めるように残す。
func AuditText(s string) string {
	if utf8.ValidString(s) && strings.IndexByte(s, 0) < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == 0 || (r == utf8.RuneError && n == 1) {
			fmt.Fprintf(&b, `\x%02x`, s[i])
		} else {
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// AuditDetails は、監査の details（JSONB）に書く値を返す。nil なら NULL。
//
// ★**JSONB は `\u0000` を断り、INSERT ごと失敗する。** MFA の解除の理由のように
// 送り手が書いた値が入るので、AuditText と同じく `\x00` の形に置き換える。
// 不正な UTF-8 は json.Marshal が U+FFFD にする（JSONB は断らない）。
func AuditDetails(details map[string]interface{}) interface{} {
	if details == nil {
		return nil
	}
	b, _ := json.Marshal(details)
	if len(b) == 0 {
		return nil
	}
	// `\\` を先に組として読むので、`\\u0000`（文字としての \u0000）には触らない。
	return auditJSONNUL.Replace(string(b))
}

var auditJSONNUL = strings.NewReplacer(`\\`, `\\`, `\u0000`, `\\x00`)

// insertAuditLog is the one INSERT INTO audit_logs for semantic rows. Callers
// that must record a change in the same transaction as the change (the
// enrollment tokens, migration 521) pass their pgx.Tx.
func insertAuditLog(ctx context.Context, q auditExecer, entry *AuditLog) error {
	_, err := q.Exec(ctx, `
		INSERT INTO audit_logs
		       (user_id, user_email, action, resource_id, ip_address, status_code, details, tenant_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, `+AuditTenantValue("$8", "$1")+`)`,
		AuditText(entry.UserID), // ログイン失敗の行では、送り手が書いたメールアドレス
		AuditText(entry.UserEmail),
		AuditText(entry.Action),
		AuditText(entry.ResourceID),
		AuditText(entry.IPAddress),
		entry.StatusCode,
		AuditDetails(entry.Details),
		entry.TenantID,
	)
	return err
}

// AuditFilter holds optional filters for listing audit logs.
type AuditFilter struct {
	UserID     string // exact match on user_id
	UserEmail  string // partial match on user_email
	Action     string // exact match on action (e.g. "login")
	Method     string // HTTP method prefix: GET, POST, PUT, DELETE
	OnlyErrors bool   // only status_code >= 400

	// TenantID は、このテナントの行（audit_logs.tenant_id、migration 539）だけに絞る。
	// 空なら絞らない（呼び出し側が絞らないと決めたときだけ。handler は必ず入れる）。
	TenantID string
	// WithUnattributed は、テナントの分からない行（書き込み時に利用者を辿れなかった
	// 行 —— 失敗したログインやシステムの操作）も含める。どのテナントのものか
	// 分からないので、プラットフォーム運用者にだけ見せる。
	WithUnattributed bool
}

// List returns audit logs newest-first with pagination and optional filters.
// auditListWhere builds the WHERE clause and arguments for List.
//
// **切り出してあるのは、検査が本物を呼べるようにするためです。**
// 公開はしません —— `List` からしか使わないので、公開すると
// `TestStoreSymbolsAreReachable` の数が1つ増えます。
// 検査ファイルには `buildAuditWhere` という写しが置いてありましたが、
// **`UserID` と `Action` の絞り込みがありません** —— 5つのうち2つが、
// 写しには存在しないまま「確かめた」ことになっていました。
func auditListWhere(f AuditFilter) (string, []interface{}) {
	conds := []string{"1=1"}
	args := []interface{}{}

	if f.UserID != "" {
		conds = append(conds, fmt.Sprintf("user_id = $%d", len(args)+1))
		args = append(args, f.UserID)
	}
	if f.UserEmail != "" {
		// 書き込み時の user_email は空なので、読むときに解決した email
		// （users との JOIN）に対しても効かせる。呼び出し側の FROM 句は
		// `audit_logs a LEFT JOIN users u` である前提。
		conds = append(conds, fmt.Sprintf("COALESCE(NULLIF(a.user_email,''), u.email, '') ILIKE $%d", len(args)+1))
		args = append(args, "%"+f.UserEmail+"%")
	}
	if f.Action != "" {
		conds = append(conds, fmt.Sprintf("action = $%d", len(args)+1))
		args = append(args, f.Action)
	}
	if f.Method != "" {
		conds = append(conds, fmt.Sprintf("action ILIKE $%d", len(args)+1))
		args = append(args, f.Method+"%")
	}
	if f.OnlyErrors {
		// **値を取らない条件です。** 番号は進めません。
		conds = append(conds, "status_code >= 400")
	}
	if f.TenantID != "" {
		conds = append(conds, AuditTenantCondition("a", len(args)+1, f.WithUnattributed))
		args = append(args, f.TenantID)
	}
	return "WHERE " + strings.Join(conds, " AND "), args
}

// AuditTenantCondition は、`audit_logs <auditAlias>` の行をテナントで絞る条件を
// 返す。$<n> にテナント ID を渡す。書き出し・一覧・タイムライン・署名付き書き出し・
// ログ分析が同じ規則を使うための共有。
//
// 以前は操作した利用者を users と JOIN して辿っていた。users にも RLS があるので、
// RLS を有効にした接続では他テナントの利用者が見えず、他社の行が「利用者を辿れない
// 行」として運用者に出ていた。いまは書き込み時に入れた列（migration 539）だけで
// 判定するので、接続の RLS に左右されない。
func AuditTenantCondition(auditAlias string, n int, withUnattributed bool) string {
	cond := fmt.Sprintf("%s.tenant_id = $%d::uuid", auditAlias, n)
	if withUnattributed {
		return fmt.Sprintf("(%s OR %s.tenant_id IS NULL)", cond, auditAlias)
	}
	return cond
}

// AuditTenantValue は、監査ログを書くときの tenant_id の値の式を返す。tenantParam
// （呼び出し元が知っているテナント。空文字可）を優先し、無ければ userParam の利用者の
// テナントを引く。どちらも分からなければ NULL（運用者にだけ見える行）。
//
// 書き手が 4 か所に分かれているので（AuditStore・HTTP の監査 middleware・
// パスワードポリシー・権限の付与）、規則をここ 1 つにしておく。
func AuditTenantValue(tenantParam, userParam string) string {
	return fmt.Sprintf("COALESCE(NULLIF(%s::text, '')::uuid, "+
		"(SELECT u.tenant_id FROM users u WHERE u.id::text = NULLIF(%s::text, '')))",
		tenantParam, userParam)
}

func (s *AuditStore) List(ctx context.Context, limit, offset int, f AuditFilter) ([]*AuditLog, int, error) {
	where, args := auditListWhere(f)
	idx := len(args) + 1

	var total int
	countArgs := make([]interface{}, len(args))
	copy(countArgs, args)
	if err := s.pool.QueryRow(ctx,
		"SELECT COUNT(*) FROM audit_logs a LEFT JOIN users u ON u.id::text = a.user_id "+where,
		countArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	args = append(args, limit, offset)
	// user_email は書き込み時に埋まらない（HTTP middleware はコンテキストに email を
	// 持たない）ので、**読むときに users から引く**。過去の行にも効く。
	// user_id は TEXT で、env フォールバック時代の 'admin' など UUID でない値も
	// 入っているため、u.id::text と突き合わせる。
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT a.id, a.timestamp, COALESCE(a.user_id,''),
		       COALESCE(NULLIF(a.user_email,''), u.email, ''),
		       a.action, COALESCE(a.resource_id,''), COALESCE(a.ip_address,''),
		       a.status_code, COALESCE(a.details,'{}')
		FROM audit_logs a
		LEFT JOIN users u ON u.id::text = a.user_id
		%s
		ORDER BY a.timestamp DESC
		LIMIT $%d OFFSET $%d`, where, idx, idx+1),
		args...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var logs []*AuditLog
	for rows.Next() {
		var l AuditLog
		var detailsJSON string
		if err := rows.Scan(
			&l.ID, &l.Timestamp, &l.UserID, &l.UserEmail,
			&l.Action, &l.ResourceID, &l.IPAddress,
			&l.StatusCode, &detailsJSON,
		); err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(detailsJSON), &l.Details)
		logs = append(logs, &l)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return logs, total, nil
}

// ─── 配布ディレクトリの入れ替わり ─────────────────────────────────

// AgentDistChangeAction は、配布物の入れ替わりを残すときの action です。
//
// **新しい表を作りません。** 監査ログは追記専用で、すでに details(JSONB) を
// 持っています。ここに入れておけば、前回値の復元も同じ表から引けます
// （api を再起動すると覚えていた集合は消えるので、復元できることが要ります）。
const AgentDistChangeAction = "agent_dist.content_changed"

// AgentDistFirstSeenAction は、前回値の記録が無いファイルを初めて観測したとき
// の action です。**入れ替わりと分けます** —— 混ぜると、この仕組みを入れた
// 直後の 1 周期が「全件が入れ替わった」として残ります。
const AgentDistFirstSeenAction = "agent_dist.first_seen"

// LastDigests は、ファイルごとに最後に記録された sha256 を返します。
//
// 初回観測の行も見ます。見ないと、一度も入れ替わっていないファイルの前回値が
// 永久に「記録が無い」になり、**再起動のたびに初回観測として残り続けます。**
//
// `id DESC` は同値の timestamp を決定的にするためです。**実 DB で入れて確かめ
// ました** —— 同じ時刻の 2 行があると、これが無いと古い方が返ることがあります
// （実測: tiebreaker 無しで新しい行ではなく古い行が返った）。`id` はランダムな
// UUID なので「新しい方」を選ぶ保証はありません。**保証するのは安定性だけ**です。
// 実運用では 1 件ずつ別トランザクションで入るので時刻は異なります。
func (s *AuditStore) LastDigests(ctx context.Context) (map[string]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (resource_id)
		       resource_id, COALESCE(details->>'to', '')
		  FROM audit_logs
		 WHERE action IN ($1, $2)
		   AND resource_id <> ''
		 ORDER BY resource_id, timestamp DESC, id DESC`,
		AgentDistChangeAction, AgentDistFirstSeenAction)
	if err != nil {
		return nil, fmt.Errorf("store: last agent dist digests: %w", err)
	}
	defer rows.Close()

	out := map[string]string{}
	for rows.Next() {
		var file, digest string
		if err := rows.Scan(&file, &digest); err != nil {
			return nil, fmt.Errorf("store: scan agent dist digest: %w", err)
		}
		// 消えたファイルの行は to が空です。**「記録が無い」と同じ扱いにします** ——
		// 置き直されたら、それは入れ替わりではなく再登場なので。
		if digest != "" {
			out[file] = digest
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate agent dist digests: %w", err)
	}
	return out, nil
}

// RecordChange は配布物 1 件の入れ替わりを監査ログに残します。
//
// user_id は空です。**この操作に利用者はいません** —— サーバが気づいたことを
// 残しているだけで、置いた主体は分かりません（それが分かるなら、そもそもこの
// 記録は要りません）。主体まで要るならホスト側の監査が必要です
// （deploy/auditd/edr-dist.rules）。
func (s *AuditStore) RecordChange(ctx context.Context, file, from, to string) error {
	action := AgentDistChangeAction
	if from == "" {
		action = AgentDistFirstSeenAction
	}
	return s.Insert(ctx, &AuditLog{
		Action:     action,
		ResourceID: file,
		StatusCode: 200,
		Details: map[string]interface{}{
			"from": from,
			"to":   to,
		},
	})
}
