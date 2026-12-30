package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// カスタムフィールド（migration 583）。
//
// アラートと端末に、各社が自分の項目（担当部署・顧客番号など）を持たせる。
// 定義（custom_field_definitions）と値（custom_field_values）を分けて持ち、
// 値は文字列で保存する。**型の検査は書くときにここで行う**（読む側は信じてよい）。
//
// どの問い合わせも `tenant_id = $n` を書き、ctx にもテナントを重ねる
// （RLS と二重。片方を書き忘れても他社の行に届かない）。

// CustomFieldEntityTypes は項目を持たせられる対象。
var CustomFieldEntityTypes = map[string]bool{"alert": true, "endpoint": true}

// CustomFieldTypes は項目の型。
var CustomFieldTypes = map[string]bool{
	"text": true, "number": true, "boolean": true, "select": true, "date": true,
}

var customFieldNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// customFieldNumberRe は 10 進の数（符号・小数・指数を許す）。NaN・Inf・16 進は通さない。
var customFieldNumberRe = regexp.MustCompile(`^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`)

const (
	customFieldMaxText     = 1000
	customFieldMaxOptions  = 50
	customFieldMaxOptLen   = 100
	customFieldMaxDisplay  = 100
	customFieldDateLayout  = "2006-01-02"
	customFieldMaxPerScope = 100
)

// CustomField は 1 つの項目の定義。
type CustomField struct {
	ID           string    `json:"id"`
	EntityType   string    `json:"entity_type"`
	FieldName    string    `json:"field_name"`
	DisplayName  string    `json:"display_name"`
	FieldType    string    `json:"field_type"`
	Required     bool      `json:"required"`
	DefaultValue *string   `json:"default_value,omitempty"`
	Options      []string  `json:"options"`
	Enabled      bool      `json:"enabled"`
	DisplayOrder int       `json:"display_order"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// CustomFieldInput は作成・更新の本文。更新では nil の項目を変えない。
type CustomFieldInput struct {
	EntityType   *string   `json:"entity_type"`
	FieldName    *string   `json:"field_name"`
	DisplayName  *string   `json:"display_name"`
	FieldType    *string   `json:"field_type"`
	Required     *bool     `json:"required"`
	DefaultValue *string   `json:"default_value"`
	Options      *[]string `json:"options"`
	Enabled      *bool     `json:"enabled"`
	DisplayOrder *int      `json:"display_order"`
}

// CustomFieldValue は対象 1 つに対する項目 1 つの値。
// Value が nil なら未入力（既定値があれば DefaultValue に出る）。
type CustomFieldValue struct {
	CustomField
	Value     *string    `json:"value"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	ValueAt   *time.Time `json:"value_updated_at,omitempty"`
}

// CustomFieldError は利用者が直せる誤り（400 で返す）。
type CustomFieldError struct{ Msg string }

func (e *CustomFieldError) Error() string { return e.Msg }

func cfInvalid(format string, a ...any) error {
	return &CustomFieldError{Msg: fmt.Sprintf(format, a...)}
}

// ErrCustomFieldExists は同じ対象に同じ項目名がすでにあるとき。
var ErrCustomFieldExists = errors.New("同じ対象に同じフィールド名がすでにあります")

// CheckCustomFieldValue は値が型と選択肢に合うかを確かめ、保存する形に整える。
// 定義の既定値の検査にも使う。
func CheckCustomFieldValue(fieldType string, options []string, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	switch fieldType {
	case "text":
		if len([]rune(v)) > customFieldMaxText {
			return "", cfInvalid("テキストは %d 文字までです", customFieldMaxText)
		}
		return v, nil
	case "number":
		// 入力の文字列をそのまま保存する。float64 を通して書き直すと、
		// 9007199254740993 のような大きい整数が黙って別の値に変わる。
		if !customFieldNumberRe.MatchString(v) {
			return "", cfInvalid("数値として読めません: %q", raw)
		}
		if f, err := strconv.ParseFloat(v, 64); err != nil || math.IsInf(f, 0) {
			return "", cfInvalid("数値が大きすぎます: %q", raw)
		}
		return v, nil
	case "boolean":
		switch strings.ToLower(v) {
		case "true":
			return "true", nil
		case "false":
			return "false", nil
		}
		return "", cfInvalid("真偽値は true か false です: %q", raw)
	case "select":
		for _, o := range options {
			if o == v {
				return v, nil
			}
		}
		return "", cfInvalid("選択肢にない値です: %q", raw)
	case "date":
		if _, err := time.Parse(customFieldDateLayout, v); err != nil {
			return "", cfInvalid("日付は YYYY-MM-DD で入力してください: %q（%v）", raw, err)
		}
		return v, nil
	}
	return "", cfInvalid("不明な型です: %q", fieldType)
}

func cleanOptions(fieldType string, in []string) ([]string, error) {
	if fieldType != "select" {
		return []string{}, nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, o := range in {
		o = strings.TrimSpace(o)
		if o == "" || seen[o] {
			continue
		}
		if len([]rune(o)) > customFieldMaxOptLen {
			return nil, cfInvalid("選択肢は 1 つ %d 文字までです", customFieldMaxOptLen)
		}
		seen[o] = true
		out = append(out, o)
	}
	if len(out) == 0 {
		return nil, cfInvalid("選択肢の型には選択肢を 1 つ以上入れてください")
	}
	if len(out) > customFieldMaxOptions {
		return nil, cfInvalid("選択肢は %d 個までです", customFieldMaxOptions)
	}
	return out, nil
}

func cleanDefault(fieldType string, options []string, d *string) (*string, error) {
	if d == nil || strings.TrimSpace(*d) == "" {
		return nil, nil
	}
	v, err := CheckCustomFieldValue(fieldType, options, *d)
	if err != nil {
		return nil, cfInvalid("既定値が不正です（%s）", err.Error())
	}
	return &v, nil
}

func cleanDisplay(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", cfInvalid("表示名は必須です")
	}
	if len([]rune(s)) > customFieldMaxDisplay {
		return "", cfInvalid("表示名は %d 文字までです", customFieldMaxDisplay)
	}
	return s, nil
}

// CustomFieldStore は定義と値を読み書きする。
type CustomFieldStore struct{ pool *pgxpool.Pool }

func NewCustomFieldStore(pool *pgxpool.Pool) *CustomFieldStore {
	return &CustomFieldStore{pool: pool}
}

func cfTenantOrErr(tenant string) error {
	if strings.TrimSpace(tenant) == "" {
		return errors.New("テナントが分からない呼び出しです")
	}
	return nil
}

const customFieldCols = `id::text, entity_type, field_name, display_name, field_type, required,
	default_value, options, enabled, display_order, created_at, updated_at`

func scanCustomField(row pgx.Row) (*CustomField, error) {
	f := &CustomField{}
	var opts []byte
	if err := row.Scan(&f.ID, &f.EntityType, &f.FieldName, &f.DisplayName, &f.FieldType,
		&f.Required, &f.DefaultValue, &opts, &f.Enabled, &f.DisplayOrder,
		&f.CreatedAt, &f.UpdatedAt); err != nil {
		return nil, err
	}
	f.Options = []string{}
	if len(opts) > 0 {
		if err := json.Unmarshal(opts, &f.Options); err != nil {
			return nil, fmt.Errorf("options を読めません: %w", err)
		}
	}
	return f, nil
}

// List は定義を並び順で返す。entityType が空なら両方。
func (s *CustomFieldStore) List(ctx context.Context, tenant, entityType string) ([]*CustomField, error) {
	if err := cfTenantOrErr(tenant); err != nil {
		return nil, err
	}
	ctx = WithTenant(ctx, tenant)
	q := `SELECT ` + customFieldCols + ` FROM custom_field_definitions WHERE tenant_id::text = $1`
	args := []any{tenant}
	if entityType != "" {
		q += ` AND entity_type = $2`
		args = append(args, entityType)
	}
	q += ` ORDER BY entity_type, display_order, created_at`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CustomField{}
	for rows.Next() {
		f, err := scanCustomField(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// Get は定義を 1 つ返す。無ければ ErrNotFound。
func (s *CustomFieldStore) Get(ctx context.Context, tenant, id string) (*CustomField, error) {
	if err := cfTenantOrErr(tenant); err != nil {
		return nil, err
	}
	ctx = WithTenant(ctx, tenant)
	f, err := scanCustomField(s.pool.QueryRow(ctx, `SELECT `+customFieldCols+`
		FROM custom_field_definitions WHERE id::text = $1 AND tenant_id::text = $2`, id, tenant))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return f, err
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// ValidateCreate は作成の本文を確かめる（DB に触れない）。
func (in *CustomFieldInput) ValidateCreate() error {
	if in.EntityType == nil || !CustomFieldEntityTypes[*in.EntityType] {
		return cfInvalid("entity_type は alert か endpoint です")
	}
	// `__` で始まる名前は断る。`__proto__` は画面の JavaScript で値を入れる器の
	// 原型を指してしまい、その項目を含む保存が丸ごと落ちる。
	if in.FieldName == nil || !customFieldNameRe.MatchString(strings.TrimSpace(*in.FieldName)) ||
		strings.HasPrefix(strings.TrimSpace(*in.FieldName), "__") {
		return cfInvalid("フィールド名は英小文字・数字・アンダースコアで、英小文字かアンダースコアで始めてください（63 文字まで）")
	}
	if in.DisplayName == nil {
		return cfInvalid("表示名は必須です")
	}
	if _, err := cleanDisplay(*in.DisplayName); err != nil {
		return err
	}
	if in.FieldType == nil || !CustomFieldTypes[*in.FieldType] {
		return cfInvalid("field_type は text・number・boolean・select・date のどれかです")
	}
	var opts []string
	if in.Options != nil {
		opts = *in.Options
	}
	cleaned, err := cleanOptions(*in.FieldType, opts)
	if err != nil {
		return err
	}
	_, err = cleanDefault(*in.FieldType, cleaned, in.DefaultValue)
	return err
}

// Create は定義を足す。並び順は同じ対象の末尾。
func (s *CustomFieldStore) Create(ctx context.Context, tenant string, in CustomFieldInput) (*CustomField, error) {
	if err := cfTenantOrErr(tenant); err != nil {
		return nil, err
	}
	if err := in.ValidateCreate(); err != nil {
		return nil, err
	}
	var opts []string
	if in.Options != nil {
		opts = *in.Options
	}
	opts, _ = cleanOptions(*in.FieldType, opts)
	def, _ := cleanDefault(*in.FieldType, opts, in.DefaultValue)
	display, _ := cleanDisplay(*in.DisplayName)
	optsJSON, _ := json.Marshal(opts)
	required := in.Required != nil && *in.Required
	enabled := in.Enabled == nil || *in.Enabled

	ctx = WithTenant(ctx, tenant)
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM custom_field_definitions
		WHERE tenant_id::text = $1 AND entity_type = $2`, tenant, *in.EntityType).Scan(&n); err != nil {
		return nil, err
	}
	if n >= customFieldMaxPerScope {
		return nil, cfInvalid("1 つの対象に作れる項目は %d 個までです", customFieldMaxPerScope)
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO custom_field_definitions (tenant_id, entity_type, field_name, display_name,
			field_type, required, default_value, options, enabled, display_order)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8::jsonb, $9,
			COALESCE((SELECT max(display_order) + 1 FROM custom_field_definitions
			          WHERE tenant_id = $1::uuid AND entity_type = $2), 0))
		RETURNING id::text`,
		tenant, *in.EntityType, strings.TrimSpace(*in.FieldName), display, *in.FieldType,
		required, def, string(optsJSON), enabled).Scan(&id)
	if isUniqueViolation(err) {
		return nil, ErrCustomFieldExists
	}
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, tenant, id)
}

// Update は定義を変える。型・対象・項目名は変えない（入っている値が読めなく
// なるため）。同じ値が送られてくるのは受ける（画面は丸ごと送る）。
func (s *CustomFieldStore) Update(ctx context.Context, tenant, id string, in CustomFieldInput) (*CustomField, error) {
	cur, err := s.Get(ctx, tenant, id)
	if err != nil {
		return nil, err
	}
	if in.EntityType != nil && *in.EntityType != cur.EntityType {
		return nil, cfInvalid("対象（アラート・エンドポイント）は作成後に変えられません")
	}
	if in.FieldName != nil && strings.TrimSpace(*in.FieldName) != cur.FieldName {
		return nil, cfInvalid("フィールド名は作成後に変えられません")
	}
	if in.FieldType != nil && *in.FieldType != cur.FieldType {
		return nil, cfInvalid("型は作成後に変えられません（入っている値が新しい型として読めなくなるため）")
	}
	next := *cur
	if in.DisplayName != nil {
		if next.DisplayName, err = cleanDisplay(*in.DisplayName); err != nil {
			return nil, err
		}
	}
	if in.Options != nil {
		if next.Options, err = cleanOptions(cur.FieldType, *in.Options); err != nil {
			return nil, err
		}
	}
	if in.DefaultValue != nil {
		if next.DefaultValue, err = cleanDefault(cur.FieldType, next.Options, in.DefaultValue); err != nil {
			return nil, err
		}
	} else if next.DefaultValue != nil {
		// 選択肢を変えて既定値が選択肢から外れた
		if _, err := CheckCustomFieldValue(cur.FieldType, next.Options, *next.DefaultValue); err != nil {
			return nil, cfInvalid("既定値 %q が新しい選択肢に合いません（%v）", *next.DefaultValue, err)
		}
	}
	if in.Required != nil {
		next.Required = *in.Required
	}
	if in.Enabled != nil {
		next.Enabled = *in.Enabled
	}
	if in.DisplayOrder != nil {
		next.DisplayOrder = *in.DisplayOrder
	}
	optsJSON, _ := json.Marshal(next.Options)
	ctx = WithTenant(ctx, tenant)
	tag, err := s.pool.Exec(ctx, `UPDATE custom_field_definitions
		SET display_name = $3, options = $4::jsonb, default_value = $5, required = $6,
		    enabled = $7, display_order = $8, updated_at = NOW()
		WHERE id::text = $1 AND tenant_id::text = $2`,
		id, tenant, next.DisplayName, string(optsJSON), next.DefaultValue, next.Required,
		next.Enabled, next.DisplayOrder)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.Get(ctx, tenant, id)
}

// Toggle は有効・無効を切り替える。
func (s *CustomFieldStore) Toggle(ctx context.Context, tenant, id string) (*CustomField, error) {
	if err := cfTenantOrErr(tenant); err != nil {
		return nil, err
	}
	ctx = WithTenant(ctx, tenant)
	tag, err := s.pool.Exec(ctx, `UPDATE custom_field_definitions
		SET enabled = NOT enabled, updated_at = NOW()
		WHERE id::text = $1 AND tenant_id::text = $2`, id, tenant)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.Get(ctx, tenant, id)
}

// Delete は定義と、その値をすべて消す（ON DELETE CASCADE）。
func (s *CustomFieldStore) Delete(ctx context.Context, tenant, id string) error {
	if err := cfTenantOrErr(tenant); err != nil {
		return err
	}
	ctx = WithTenant(ctx, tenant)
	tag, err := s.pool.Exec(ctx, `DELETE FROM custom_field_definitions
		WHERE id::text = $1 AND tenant_id::text = $2`, id, tenant)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// entityExists は対象（アラート・端末）がこのテナントにあるかを確かめる。
// 無い対象に値を書けると、他社の ID や架空の ID に値をぶら下げられる。
func (s *CustomFieldStore) entityExists(ctx context.Context, tenant, entityType, entityID string) error {
	var table string
	switch entityType {
	case "alert":
		table = "alerts"
	case "endpoint":
		table = "agents"
	default:
		return cfInvalid("entity_type は alert か endpoint です")
	}
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+`
		WHERE id::text = $1 AND tenant_id::text = $2)`, entityID, tenant).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}

// Values は対象 1 つについて、**有効な**項目と値を並び順で返す。
func (s *CustomFieldStore) Values(ctx context.Context, tenant, entityType, entityID string) ([]*CustomFieldValue, error) {
	if err := cfTenantOrErr(tenant); err != nil {
		return nil, err
	}
	ctx = WithTenant(ctx, tenant)
	if err := s.entityExists(ctx, tenant, entityType, entityID); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT d.id::text, d.entity_type, d.field_name, d.display_name,
			d.field_type, d.required, d.default_value, d.options, d.enabled, d.display_order,
			d.created_at, d.updated_at, v.value, COALESCE(v.updated_by, ''), v.updated_at
		FROM custom_field_definitions d
		LEFT JOIN custom_field_values v
		       ON v.field_id = d.id AND v.entity_id = $3 AND v.tenant_id = d.tenant_id
		WHERE d.tenant_id::text = $1 AND d.entity_type = $2 AND d.enabled
		ORDER BY d.display_order, d.created_at`, tenant, entityType, entityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CustomFieldValue{}
	for rows.Next() {
		v := &CustomFieldValue{}
		var opts []byte
		if err := rows.Scan(&v.ID, &v.EntityType, &v.FieldName, &v.DisplayName, &v.FieldType,
			&v.Required, &v.DefaultValue, &opts, &v.Enabled, &v.DisplayOrder,
			&v.CreatedAt, &v.UpdatedAt, &v.Value, &v.UpdatedBy, &v.ValueAt); err != nil {
			return nil, err
		}
		v.Options = []string{}
		if len(opts) > 0 {
			if err := json.Unmarshal(opts, &v.Options); err != nil {
				return nil, fmt.Errorf("options を読めません: %w", err)
			}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// PlanValueWrites は送られた値を定義に照らして、書く値と消す項目に分ける。
// DB に触れないので試験から直接呼べる。
//
//   - 知らない項目名・無効の項目は断る（黙って捨てると、保存できたように見える）
//   - nil か空文字は「値を消す」。必須の項目は消させない
//   - それ以外は型と選択肢で検査して整える
func PlanValueWrites(defs []*CustomField, in map[string]*string) (set map[string]string, clear []string, err error) {
	byName := map[string]*CustomField{}
	for _, d := range defs {
		byName[d.FieldName] = d
	}
	set = map[string]string{}
	for name, raw := range in {
		d, ok := byName[name]
		if !ok {
			return nil, nil, cfInvalid("知らないフィールドです: %q", name)
		}
		if !d.Enabled {
			return nil, nil, cfInvalid("無効にしたフィールドには書けません: %q", name)
		}
		if raw == nil || strings.TrimSpace(*raw) == "" {
			if d.Required {
				return nil, nil, cfInvalid("「%s」は必須です", d.DisplayName)
			}
			clear = append(clear, d.ID)
			continue
		}
		v, err := CheckCustomFieldValue(d.FieldType, d.Options, *raw)
		if err != nil {
			return nil, nil, cfInvalid("「%s」: %s", d.DisplayName, err.Error())
		}
		set[d.ID] = v
	}
	return set, clear, nil
}

// SetValues は対象 1 つの値をまとめて書く（送られた項目だけ。1 つでも不正なら
// 何も書かない）。
func (s *CustomFieldStore) SetValues(ctx context.Context, tenant, entityType, entityID, actor string, in map[string]*string) ([]*CustomFieldValue, error) {
	if err := cfTenantOrErr(tenant); err != nil {
		return nil, err
	}
	if !CustomFieldEntityTypes[entityType] {
		return nil, cfInvalid("entity_type は alert か endpoint です")
	}
	ctx = WithTenant(ctx, tenant)
	if err := s.entityExists(ctx, tenant, entityType, entityID); err != nil {
		return nil, err
	}
	defs, err := s.List(ctx, tenant, entityType)
	if err != nil {
		return nil, err
	}
	set, clear, err := PlanValueWrites(defs, in)
	if err != nil {
		return nil, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for fieldID, v := range set {
		if _, err := tx.Exec(ctx, `INSERT INTO custom_field_values (field_id, entity_id, tenant_id, value, updated_by)
			VALUES ($1::uuid, $2, $3::uuid, $4, $5)
			ON CONFLICT (field_id, entity_id)
			DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
			fieldID, entityID, tenant, v, actor); err != nil {
			return nil, err
		}
	}
	for _, fieldID := range clear {
		if _, err := tx.Exec(ctx, `DELETE FROM custom_field_values
			WHERE field_id::text = $1 AND entity_id = $2 AND tenant_id::text = $3`,
			fieldID, entityID, tenant); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.Values(ctx, tenant, entityType, entityID)
}
