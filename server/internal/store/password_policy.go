package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// PasswordPolicy はパスワードの強制に使うポリシーです。
//
// ★**出どころは password_policies（管理画面が保存する表）の有効な行です。**
// 以前は password_policy（id=1 の 1 行、migration 045）を読んでいましたが、
// 管理画面（/admin/password-policy）は password_policies（migration 106）を
// 読み書きしていました。**画面で保存しても、パスワード変更で効く規則は
// 変わりませんでした**（画面は最低 12 文字・記号必須と出し、効いていたのは
// 最低 8 文字・数字必須だけ）。旧表は password_policies に行が無いときだけ読みます。
type PasswordPolicy struct {
	ID               int       `json:"id"`
	MinLength        int       `json:"min_length"`
	MaxLength        int       `json:"max_length"`
	RequireUppercase bool      `json:"require_uppercase"`
	RequireLowercase bool      `json:"require_lowercase"`
	RequireNumber    bool      `json:"require_number"`
	RequireSpecial   bool      `json:"require_special"`
	MinSpecialChars  int       `json:"min_special_chars"`
	MaxAgeDays       int       `json:"max_age_days"`
	HistoryCount     int       `json:"history_count"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// BcryptMaxPasswordBytes は bcrypt が受け付けるパスワードの長さ（バイト）。
const BcryptMaxPasswordBytes = 72

// DefaultPasswordPolicy は password_policies の列の既定と同じです（migration 106）。
// 読めないときに使います。**読めないことを理由に緩めません。**
func DefaultPasswordPolicy() *PasswordPolicy {
	return &PasswordPolicy{
		MinLength: 12, MaxLength: 128,
		RequireUppercase: true, RequireLowercase: true, RequireNumber: true, RequireSpecial: true,
		MinSpecialChars: 1, MaxAgeDays: 90, HistoryCount: 5,
	}
}

// PasswordPolicyError はポリシーに合わないパスワードを断った理由です。
type PasswordPolicyError struct{ Violations []string }

func (e *PasswordPolicyError) Error() string {
	return "パスワードがポリシーを満たしていません: " + strings.Join(e.Violations, "; ")
}

// NewPasswordPolicyStoreWithPool は pool から作ります（handlers が pool しか持たないため）。
func NewPasswordPolicyStoreWithPool(pool *pgxpool.Pool) *PasswordPolicyStore {
	return &PasswordPolicyStore{pool: pool}
}

// CheckPassword は有効なポリシーで password を判定し、合わなければ
// *PasswordPolicyError を返します。ポリシーを読めなければそのエラーを返します
// （呼び出し側は**設定を断る**こと。既定で通すと、緩い規則で設定できてしまう）。
func (s *PasswordPolicyStore) CheckPassword(ctx context.Context, password string) error {
	p, err := s.Get(ctx)
	if err != nil {
		return err
	}
	if v := s.Violations(password, p); len(v) > 0 {
		return &PasswordPolicyError{Violations: v}
	}
	return nil
}

// PasswordPolicyStore handles DB access for the password_policy table.
type PasswordPolicyStore struct {
	pool *pgxpool.Pool
}

func NewPasswordPolicyStore(db *DB) *PasswordPolicyStore {
	return &PasswordPolicyStore{pool: db.Pool()}
}

// Get returns the current password policy. It uses a short timeout so callers
// are not blocked if the DB is slow.
func (s *PasswordPolicyStore) Get(ctx context.Context) (*PasswordPolicy, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var p PasswordPolicy
	err := s.pool.QueryRow(ctx, `
		SELECT min_length, max_length, require_uppercase, require_lowercase,
		       require_digits, require_special, min_special_chars, max_age_days,
		       password_history_count, updated_at
		FROM password_policies WHERE is_active = TRUE ORDER BY created_at LIMIT 1`,
	).Scan(
		&p.MinLength, &p.MaxLength, &p.RequireUppercase, &p.RequireLowercase,
		&p.RequireNumber, &p.RequireSpecial, &p.MinSpecialChars, &p.MaxAgeDays,
		&p.HistoryCount, &p.UpdatedAt,
	)
	if err == nil {
		return &p, nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		// 表はあるが有効な行が無い。管理画面はこのとき既定（12 文字・4 種）を
		// 出すので、強制も同じ既定にします（旧表の 8 文字に落とすと、画面の
		// 言う規則より緩く強制されます）。
		return DefaultPasswordPolicy(), nil
	}
	var pgErr *pgconn.PgError
	if !(errors.As(err, &pgErr) && pgErr.Code == "42P01") {
		return nil, fmt.Errorf("パスワードポリシーの取得に失敗しました: %w", err)
	}
	// 表そのものが無い古い DB だけ旧表を読みます。
	p = PasswordPolicy{}
	err = s.pool.QueryRow(ctx, `
		SELECT id, min_length, require_uppercase, require_lowercase,
		       require_number, require_special, max_age_days, history_count, updated_at
		FROM password_policy WHERE id = 1`,
	).Scan(
		&p.ID, &p.MinLength, &p.RequireUppercase, &p.RequireLowercase,
		&p.RequireNumber, &p.RequireSpecial, &p.MaxAgeDays, &p.HistoryCount, &p.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("パスワードポリシーの取得に失敗しました: %w", err)
	}
	return &p, nil
}

// Update overwrites the singleton row with the supplied policy values.
func (s *PasswordPolicyStore) Update(ctx context.Context, policy PasswordPolicy) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// 書くのも password_policies（読む表と同じ）。
	_, err := s.pool.Exec(ctx, `
		UPDATE password_policies
		SET min_length             = $1,
		    require_uppercase      = $2,
		    require_lowercase      = $3,
		    require_digits         = $4,
		    require_special        = $5,
		    max_age_days           = $6,
		    password_history_count = $7,
		    updated_at             = NOW()
		WHERE is_active = TRUE`,
		policy.MinLength,
		policy.RequireUppercase,
		policy.RequireLowercase,
		policy.RequireNumber,
		policy.RequireSpecial,
		policy.MaxAgeDays,
		policy.HistoryCount,
	)
	if err != nil {
		return fmt.Errorf("パスワードポリシーの更新に失敗しました: %w", err)
	}
	return nil
}

// Validate checks password against the policy and returns an error listing ALL
// violations (not just the first one). Returns nil if the password is compliant.
// This method is safe to call concurrently — it reads only from the supplied
// policy value, which is already resolved.
func (s *PasswordPolicyStore) Validate(password string, policy *PasswordPolicy) error {
	// 判定は Violations の 1 か所だけ（以前は同じ判定が 2 つあり、片方にだけ
	// 項目を足すと食い違った）。
	if v := s.Violations(password, policy); len(v) > 0 {
		return &PasswordPolicyError{Violations: v}
	}
	return nil
}

// Violations returns each individual policy violation as a string slice.
// Useful for returning structured JSON to the client.
func (s *PasswordPolicyStore) Violations(password string, policy *PasswordPolicy) []string {
	var violations []string

	// ★**文字数は文字で数えます**（len はバイト数）。バイトで数えると
	// 「ああああAa1!」（8 文字・16 バイト）が「12 文字以上」を通ります。
	chars := utf8.RuneCountInString(password)
	if chars < policy.MinLength {
		violations = append(violations,
			fmt.Sprintf("パスワードは%d文字以上である必要があります（現在: %d文字）",
				policy.MinLength, chars))
	}

	if policy.MaxLength > 0 && chars > policy.MaxLength {
		violations = append(violations,
			fmt.Sprintf("パスワードは%d文字以下である必要があります（現在: %d文字）",
				policy.MaxLength, chars))
	}
	// bcrypt は 72 バイトを超えると断ります（ErrPasswordTooLong）。ポリシーが
	// 通しても保存の段で 500 になるので、ここで理由つきで断ります。
	if len(password) > BcryptMaxPasswordBytes && (policy.MaxLength == 0 || chars <= policy.MaxLength) {
		violations = append(violations,
			fmt.Sprintf("パスワードは%dバイト以下である必要があります（現在: %dバイト。日本語は 1 文字 3 バイトです）",
				BcryptMaxPasswordBytes, len(password)))
	}

	var hasUpper, hasLower, hasDigit, hasSpecial bool
	specials := 0
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSpecial = true
			specials++
		}
	}

	if policy.RequireUppercase && !hasUpper {
		violations = append(violations, "大文字（A-Z）を1文字以上含める必要があります")
	}
	if policy.RequireLowercase && !hasLower {
		violations = append(violations, "小文字（a-z）を1文字以上含める必要があります")
	}
	if policy.RequireNumber && !hasDigit {
		violations = append(violations, "数字（0-9）を1文字以上含める必要があります")
	}
	if policy.RequireSpecial && !hasSpecial {
		violations = append(violations, "記号（!@#$% など）を1文字以上含める必要があります")
	} else if policy.RequireSpecial && policy.MinSpecialChars > 1 && specials < policy.MinSpecialChars {
		violations = append(violations,
			fmt.Sprintf("記号を%d文字以上含める必要があります（現在: %d文字）", policy.MinSpecialChars, specials))
	}

	return violations
}

// ErrPasswordReused は直近の履歴と同じパスワードに変えようとしたときの理由です。
type ErrPasswordReused struct{ Count int }

func (e *ErrPasswordReused) Error() string {
	return fmt.Sprintf("直近 %d 回に使ったパスワードは使えません", e.Count)
}

// CheckPasswordForUser は CheckPassword に加えて、**その利用者の履歴**と比べます
// （password_history、migration 544。直近 HistoryCount 件。今のパスワードも含む）。
//
// 以前は管理画面の「直近 N 回は再利用不可」を保存できても、比べる履歴が
// どこにもありませんでした。
func (s *PasswordPolicyStore) CheckPasswordForUser(ctx context.Context, userID, password string) error {
	p, err := s.Get(ctx)
	if err != nil {
		return err
	}
	if v := s.Violations(password, p); len(v) > 0 {
		return &PasswordPolicyError{Violations: v}
	}
	if p.HistoryCount <= 0 || userID == "" {
		return nil
	}
	// UUID でない利用者（環境変数の管理者 "admin" など）には履歴がありません。
	// 列を text に直して比べると索引が効かず、変更のたびに表を全部読むので、
	// 先に UUID として確かめて uuid のまま比べます。
	if !isUUID(userID) {
		return nil
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.pool.Query(hctx, `
		SELECT password_hash FROM password_history
		WHERE user_id = $1::uuid ORDER BY created_at DESC, id DESC LIMIT $2`, userID, p.HistoryCount)
	if err != nil {
		return fmt.Errorf("パスワードの履歴を読めませんでした: %w", err)
	}
	defer rows.Close()
	var hashes []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return fmt.Errorf("パスワードの履歴を読めませんでした: %w", err)
		}
		hashes = append(hashes, h)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("パスワードの履歴を読めませんでした: %w", err)
	}
	for _, h := range hashes {
		if bcrypt.CompareHashAndPassword([]byte(h), []byte(password)) == nil {
			return &ErrPasswordReused{Count: p.HistoryCount}
		}
	}
	return nil
}

// isUUID は s が UUID として読めるかを答えます（履歴を持つのは UUID の利用者だけ）。
func isUUID(s string) bool {
	_, err := uuid.Parse(s)
	return err == nil
}
