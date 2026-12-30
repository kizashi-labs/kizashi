package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/safego"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// UserStore handles user database operations.
// ErrAdminLocked は、正しいパスワードだが管理者がロックしている利用者のログイン。
var ErrAdminLocked = errors.New("アカウントは管理者によりロックされています。管理者に連絡してください")

type UserStore struct {
	pool *pgxpool.Pool
}

func NewUserStore(db *DB) *UserStore {
	return &UserStore{pool: db.Pool()}
}

// UserRow mirrors the users table.
type UserRow struct {
	ID                 string     `json:"id"`
	Email              string     `json:"email"`
	FullName           string     `json:"full_name"`
	Role               string     `json:"role"`
	TenantID           string     `json:"tenant_id"`
	MFAEnabled         bool       `json:"mfa_enabled"`
	LastLogin          *time.Time `json:"last_login,omitempty"`
	IsActive           bool       `json:"is_active"`
	MustChangePassword bool       `json:"must_change_password"`
	// IsLocked は管理者がロックしたか（admin_locked_at）。誤入力による自動ロック
	// （locked_until）は含まない —— あちらは期限付きで、ログインのときにしか効かない。
	IsLocked  bool      `json:"is_locked"`
	CreatedAt time.Time `json:"created_at"`
}

// 既定のアカウントロック（ポリシーを読めないとき）。password_policies の
// 列の既定（lockout_attempts 5・lockout_duration_minutes 30）と同じ値にします。
// 以前はこの定数（5 回・15 分）だけが効き、管理画面の設定は読まれていませんでした。
const (
	maxFailedLogins   = 5
	loginLockDuration = 30 * time.Minute
)

// loginPolicy はログインで使うポリシーの値（ロックと有効期限）です。
// 読めなければ既定に戻します —— ログインを止めるわけにはいかないので、
// ここはパスワードの設定（読めなければ断る）と扱いが違います。
func (s *UserStore) loginPolicy(ctx context.Context) (attempts int, lock time.Duration, maxAgeDays int, err error) {
	attempts, lock = maxFailedLogins, loginLockDuration
	var a, m, age int
	err = s.pool.QueryRow(ctx, `
		SELECT lockout_attempts, lockout_duration_minutes, max_age_days
		FROM password_policies WHERE is_active = TRUE ORDER BY created_at LIMIT 1`).Scan(&a, &m, &age)
	if errors.Is(err, pgx.ErrNoRows) {
		// 有効な行が無い: 管理画面が出す既定（列の既定）と同じ値。期限も既定の 90 日。
		return attempts, lock, DefaultPasswordPolicy().MaxAgeDays, nil
	}
	if err != nil {
		return attempts, lock, 0, fmt.Errorf("ログインのポリシーを読めませんでした: %w", err)
	}
	if a > 0 {
		attempts = a
	}
	if m > 0 {
		lock = time.Duration(m) * time.Minute
	}
	return attempts, lock, age, nil
}

// Authenticate validates email+password and returns the user if valid.
// Failed attempts are recorded in DB; after maxFailedLogins the account
// is locked for loginLockDuration. This survives API restarts and works
// across multiple API instances without requiring Redis.
func (s *UserStore) Authenticate(ctx context.Context, email, password string) (*UserRow, error) {
	var u UserRow
	var passwordHash string
	var failedCount int
	var lockedUntil *time.Time
	var passwordChangedAt *time.Time

	err := s.pool.QueryRow(ctx, `
		SELECT id, email, COALESCE(full_name,''), role,
		       COALESCE(tenant_id::text, ''),
		       mfa_enabled, last_login, is_active, must_change_password, created_at,
		       COALESCE(password_hash,''),
		       COALESCE(failed_login_count, 0),
		       locked_until, password_changed_at,
		       admin_locked_at IS NOT NULL
		FROM users
		WHERE email = $1 AND is_active = true`,
		email,
	).Scan(
		&u.ID, &u.Email, &u.FullName, &u.Role,
		&u.TenantID,
		&u.MFAEnabled, &u.LastLogin, &u.IsActive, &u.MustChangePassword, &u.CreatedAt,
		&passwordHash,
		&failedCount,
		&lockedUntil,
		&passwordChangedAt,
		&u.IsLocked,
	)
	if err != nil {
		return nil, fmt.Errorf("ユーザーが見つかりません")
	}

	// Check DB-level lockout (persists across restarts)
	if lockedUntil != nil && time.Now().Before(*lockedUntil) {
		return nil, fmt.Errorf("アカウントがロックされています。%s まで再試行できません", lockedUntil.Format("15:04"))
	}

	if passwordHash == "" {
		return nil, fmt.Errorf("パスワードが設定されていません")
	}

	attempts, lockFor, maxAgeDays, polErr := s.loginPolicy(ctx)
	if polErr != nil {
		// 読めなくてもログインは止めません（既定の 5 回・30 分で数え、期限は見ない）。
		slog.Warn("ログインのポリシーを読めないため既定で判定します", "error", polErr)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(password)); err != nil {
		// Increment failure count; lock if threshold reached.
		//
		// **この加算が落ちると、総当たりに対するロックアウトが黙って
		// 効かなくなります。** 呼び出し側はもう応答を返しているので
		// （goroutine です）、報告先は部品ごとの件数です。
		safego.Go("store.UserStore.Authenticate", func() {
			newCount := failedCount + 1
			var err error
			if newCount >= attempts {
				lockUntil := time.Now().Add(lockFor)
				_, err = s.pool.Exec(context.Background(),
					`UPDATE users SET failed_login_count = $1, locked_until = $2 WHERE id = $3`,
					newCount, lockUntil, u.ID)
			} else {
				_, err = s.pool.Exec(context.Background(),
					`UPDATE users SET failed_login_count = $1 WHERE id = $2`,
					newCount, u.ID)
			}
			if err != nil {
				metrics.BackgroundFailed("login_lockout", err,
					"ログイン失敗回数を記録できませんでした。ロックアウトが効きません",
					"user_id", u.ID, "count", newCount)
			}
		})
		return nil, fmt.Errorf("パスワードが正しくありません")
	}

	// 管理者のロックは期限が無く、正しいパスワードでも通さない。
	// パスワードを確かめた後に断る —— 先に断ると、パスワードを知らない人にも
	// 「この利用者はロックされている」が分かる。
	if u.IsLocked {
		return nil, ErrAdminLocked
	}

	// ★**有効期限。** 管理画面の「N 日後に期限切れ」は以前どこも見ていませんでした。
	// 期限を過ぎていたら、既にある「パスワードの変更を求める」流れへ回します
	// （ログイン自体は通し、画面が変更を求める）。
	if maxAgeDays > 0 && passwordChangedAt != nil &&
		time.Since(*passwordChangedAt) > time.Duration(maxAgeDays)*24*time.Hour && !u.MustChangePassword {
		u.MustChangePassword = true
		if _, err := s.pool.Exec(ctx,
			`UPDATE users SET must_change_password = TRUE WHERE id = $1`, u.ID); err != nil {
			// 記録できなくても、この応答では変更を求めます（次のログインでもう一度）。
			metrics.BackgroundFailed("password_expiry", err,
				"期限切れのパスワードに変更の要求を記録できませんでした",
				"user_id", u.ID)
		}
	}

	// Success — reset failure count and last_login.
	//
	// **落ちると、失敗回数が積み上がったまま残ります** —— 正しい
	// パスワードで入り続けている利用者が、いずれロックされます。
	// `last_login` は休眠アカウントの棚卸しにも使われます。
	safego.Go("store.UserStore.Authenticate#2", func() {
		if _, err := s.pool.Exec(context.Background(),
			`UPDATE users SET last_login = NOW(), failed_login_count = 0, locked_until = NULL WHERE id = $1`,
			u.ID); err != nil {
			metrics.BackgroundFailed("login_lockout", err,
				"ログイン成功を記録できませんでした。失敗回数が残ったままです",
				"user_id", u.ID)
		}
	})

	return &u, nil
}

// GetByID retrieves a user by ID.
func (s *UserStore) GetByID(ctx context.Context, id string) (*UserRow, error) {
	var u UserRow
	err := s.pool.QueryRow(ctx, `
		SELECT id, email, COALESCE(full_name,''), role,
		       COALESCE(tenant_id::text, ''),
		       mfa_enabled, last_login, is_active, must_change_password, created_at,
		       admin_locked_at IS NOT NULL
		FROM users WHERE id = $1`,
		id,
	).Scan(
		&u.ID, &u.Email, &u.FullName, &u.Role,
		&u.TenantID,
		&u.MFAEnabled, &u.LastLogin, &u.IsActive, &u.MustChangePassword, &u.CreatedAt,
		&u.IsLocked,
	)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// List returns all users (admin only).
func (s *UserStore) List(ctx context.Context) ([]*UserRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, email, COALESCE(full_name,''), role,
		       mfa_enabled, last_login, is_active, must_change_password, created_at,
		       admin_locked_at IS NOT NULL
		FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*UserRow
	for rows.Next() {
		var u UserRow
		if err := rows.Scan(
			&u.ID, &u.Email, &u.FullName, &u.Role,
			&u.MFAEnabled, &u.LastLogin, &u.IsActive, &u.MustChangePassword, &u.CreatedAt,
			&u.IsLocked,
		); err != nil {
			continue
		}
		users = append(users, &u)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return users, nil
}

// Create creates a new user with a bcrypt-hashed password.
func (s *UserStore) Create(ctx context.Context, email, password, fullName, role string) (*UserRow, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("パスワードのハッシュ化に失敗しました: %w", err)
	}

	var u UserRow
	err = s.pool.QueryRow(ctx, `
		INSERT INTO users (email, password_hash, full_name, role, must_change_password)
		VALUES ($1, $2, $3, $4, TRUE)
		RETURNING id, email, COALESCE(full_name,''), role,
		          mfa_enabled, last_login, is_active, must_change_password, created_at`,
		email, string(hash), fullName, role,
	).Scan(
		&u.ID, &u.Email, &u.FullName, &u.Role,
		&u.MFAEnabled, &u.LastLogin, &u.IsActive, &u.MustChangePassword, &u.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("ユーザーの作成に失敗しました: %w", err)
	}
	return &u, nil
}

// CreateFromInvitation creates a user account from an accepted invitation.
// Sets must_change_password = false since the user sets their password during invitation acceptance.
func (s *UserStore) CreateFromInvitation(ctx context.Context, email, password, fullName, role, tenantID string) (*UserRow, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("パスワードのハッシュ化に失敗しました: %w", err)
	}

	// テナントは必須です。以前は空を既定（運用者）テナントに入れていて、
	// テナントの無い招待から運用者テナントの利用者ができていました。
	if tenantID == "" {
		return nil, fmt.Errorf("招待にテナントがありません")
	}
	var tenantParam interface{} = tenantID

	var u UserRow
	err = s.pool.QueryRow(ctx, `
		INSERT INTO users (email, password_hash, full_name, role, tenant_id, must_change_password)
		VALUES ($1, $2, $3, $4, $5, FALSE)
		RETURNING id, email, COALESCE(full_name,''), role,
		          mfa_enabled, last_login, is_active, must_change_password, created_at`,
		email, string(hash), fullName, role, tenantParam,
	).Scan(
		&u.ID, &u.Email, &u.FullName, &u.Role,
		&u.MFAEnabled, &u.LastLogin, &u.IsActive, &u.MustChangePassword, &u.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("ユーザーの作成に失敗しました: %w", err)
	}
	return &u, nil
}

// ClearMustChangePassword clears the must_change_password flag after a successful password change.
func (s *UserStore) ClearMustChangePassword(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE users SET must_change_password = FALSE, updated_at = NOW() WHERE id = $1",
		id,
	)
	return err
}

// VerifyCurrentPassword checks that the given plaintext password matches the stored hash.
// Returns nil if valid, or an error if the password is wrong or the user is not found.
func (s *UserStore) VerifyCurrentPassword(ctx context.Context, id, password string) error {
	var hash string
	err := s.pool.QueryRow(ctx,
		"SELECT COALESCE(password_hash,'') FROM users WHERE id = $1", id,
	).Scan(&hash)
	if err != nil {
		return fmt.Errorf("ユーザーが見つかりません")
	}
	if hash == "" {
		return fmt.Errorf("パスワードが設定されていません")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return fmt.Errorf("現在のパスワードが正しくありません")
	}
	return nil
}

// UpdatePassword updates a user's password.
func (s *UserStore) UpdatePassword(ctx context.Context, id, newPassword string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		"UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1",
		id, string(hash),
	)
	return err
}

// GetByEmail retrieves an active user by email address.
// Returns nil if not found.
func (s *UserStore) GetByEmail(ctx context.Context, email string) (*UserRow, error) {
	var u UserRow
	err := s.pool.QueryRow(ctx, `
		SELECT id, email, COALESCE(full_name,''), role,
		       COALESCE(tenant_id::text, ''),
		       mfa_enabled, last_login, is_active, must_change_password, created_at
		FROM users WHERE email = $1 AND is_active = true`,
		email,
	).Scan(
		&u.ID, &u.Email, &u.FullName, &u.Role,
		&u.TenantID,
		&u.MFAEnabled, &u.LastLogin, &u.IsActive, &u.MustChangePassword, &u.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// GetMFASecret returns the TOTP secret for a user (empty string if not set).
func (s *UserStore) GetMFASecret(ctx context.Context, userID string) (secret string, enabled bool, err error) {
	err = s.pool.QueryRow(ctx,
		"SELECT COALESCE(mfa_secret,''), mfa_enabled FROM users WHERE id = $1",
		userID,
	).Scan(&secret, &enabled)
	return
}

// SetMFASecret stores the TOTP secret and enables MFA for the user.
func (s *UserStore) SetMFASecret(ctx context.Context, userID, secret string) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE users SET mfa_secret = $2, mfa_enabled = TRUE, updated_at = NOW() WHERE id = $1",
		userID, secret,
	)
	return err
}

// StoreMFASecret stores the TOTP secret without enabling MFA (pending /mfa/confirm).
func (s *UserStore) StoreMFASecret(ctx context.Context, userID, secret string) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE users SET mfa_secret = $2, updated_at = NOW() WHERE id = $1",
		userID, secret,
	)
	return err
}

// EnableMFA marks MFA as enabled for the user (called after successful /mfa/confirm).
func (s *UserStore) EnableMFA(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE users SET mfa_enabled = TRUE, updated_at = NOW() WHERE id = $1",
		userID,
	)
	return err
}

// DisableMFA clears the TOTP secret and disables MFA.
func (s *UserStore) DisableMFA(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE users SET mfa_secret = NULL, mfa_enabled = FALSE, updated_at = NOW() WHERE id = $1",
		userID,
	)
	return err
}

// ClearMFAEnrollment removes a user's MFA enrollment on an administrator's
// behalf, and reports whether the user was theirs to touch.
//
// **`DisableMFA` はバックアップコードを消しません。** 秘密鍵と有効フラグ
// だけを落とすので、`mfa_backup_codes` の未使用コードがそのまま残ります。
// `VerifyBackupCode` は `mfa_enabled` を見ないため、**解除したはずの
// 利用者が、古い紙のコードで二要素を通せます。** 管理者が「解除しました」
// と言える状態にするには、両方消す必要があります。
//
// **テナントは WHERE で絞ります。** 他テナントの利用者を指定したときに
// 「消せなかった」ではなく「そんな利用者は居ない」と返せるよう、
// 更新行数を返します。0 は**存在しないか、自分のテナントの外**です ——
// どちらなのかを呼び出し側に教えないのは意図的で、他テナントの利用者 ID
// の存在を当てられないようにするためです。
func (s *UserStore) ClearMFAEnrollment(ctx context.Context, userID, tenantID string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ct, err := tx.Exec(ctx, `
		UPDATE users
		   SET mfa_secret = NULL, mfa_enabled = FALSE, updated_at = NOW()
		 WHERE id = $1::uuid AND tenant_id = $2::uuid`,
		userID, tenantID)
	if err != nil {
		return false, err
	}
	if ct.RowsAffected() == 0 {
		// 対象が居ないので、バックアップコードにも触りません。
		return false, nil
	}

	// **順序が逆だと危険です。** 先にコードを消して更新が失敗すると、
	// 二要素は有効なのに復旧手段だけが無い利用者ができます。
	if _, err := tx.Exec(ctx,
		"DELETE FROM mfa_backup_codes WHERE user_id = $1::uuid", userID); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// SaveBackupCodes stores hashed backup codes, replacing any existing ones.
func (s *UserStore) SaveBackupCodes(ctx context.Context, userID string, codes []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// Delete old codes
	if _, err := tx.Exec(ctx, "DELETE FROM mfa_backup_codes WHERE user_id = $1", userID); err != nil {
		return err
	}

	// Insert new hashed codes
	for _, code := range codes {
		hash, err := bcrypt.GenerateFromPassword([]byte(code), bcrypt.MinCost)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO mfa_backup_codes (user_id, code_hash) VALUES ($1, $2)",
			userID, string(hash),
		); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// UseBackupCode verifies and consumes a backup code. Returns false if invalid/already used.
func (s *UserStore) UseBackupCode(ctx context.Context, userID, code string) (bool, error) {
	// **候補を読み切ってから接続を返します。**
	//
	// 以前は `rows` を開いたまま、その中で `s.pool.Exec` を呼んでいました
	// —— 1つ目の接続を握ったまま2つ目を要求する形です。**同時に来た要求が
	// プールの本数を超えると、全員が互いの接続を待って進まなくなります**
	// （pgxpool の既定は 4 本。この形は検査を書いたときに詰まって
	// 見つかりました）。あいだに bcrypt の比較が入るので、握っている
	// 時間も短くありません。
	rows, err := s.pool.Query(ctx,
		"SELECT id, code_hash FROM mfa_backup_codes WHERE user_id = $1 AND used = FALSE",
		userID,
	)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	type candidate struct{ id, hash string }
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.hash); err != nil {
			// pgx はここで結果セットを終えるので、下の rows.Err() が
			// 本当の報告です。
			continue
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	// **ここまでで pgx は接続を返しています**（`Next()` が false を
	// 返した時点）。下の UPDATE は2本目を要求しません。

	for _, c := range candidates {
		if bcrypt.CompareHashAndPassword([]byte(c.hash), []byte(code)) != nil {
			continue
		}
		// **使用済みの印を書けなければ、このコードは使えていません。**
		//
		// ここは `_, _ =` でした。書けなくても `true` を返すので、
		// **一度だけ使えるはずの復旧コードが、何度でも使えます** ——
		// MFA の最後の手段が、使い捨てでなくなります。
		//
		// `used = FALSE` を条件に入れてあるのは、読んでから書くまでの
		// あいだに同じコードが使われる場合のためです。**同時に2回
		// 出されたコードは、1回だけ通ります。**
		tag, uerr := s.pool.Exec(ctx,
			"UPDATE mfa_backup_codes SET used = TRUE, used_at = NOW() WHERE id = $1 AND used = FALSE", c.id)
		if uerr != nil {
			return false, fmt.Errorf("復旧コードを使用済みにできませんでした: %w", uerr)
		}
		if tag.RowsAffected() == 0 {
			// 先に誰か（別の要求）が同じコードを使いました。
			return false, nil
		}
		return true, nil
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return false, err
	}
	return false, nil
}

// BackupCodeStatus describes one stored backup code without revealing it
// (codes are bcrypt-hashed and can never be shown again after generation).
type BackupCodeStatus struct {
	Used      bool
	CreatedAt time.Time
	UsedAt    *time.Time
}

// ListBackupCodeStatus returns the status of the user's backup codes.
func (s *UserStore) ListBackupCodeStatus(ctx context.Context, userID string) ([]BackupCodeStatus, error) {
	rows, err := s.pool.Query(ctx,
		"SELECT used, created_at, used_at FROM mfa_backup_codes WHERE user_id = $1 ORDER BY created_at, id",
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []BackupCodeStatus
	for rows.Next() {
		var st BackupCodeStatus
		if err := rows.Scan(&st.Used, &st.CreatedAt, &st.UsedAt); err != nil {
			continue
		}
		list = append(list, st)
	}
	return list, rows.Err()
}

// GenerateBackupCodes generates n random 8-character hex backup codes.
func GenerateBackupCodes(n int) ([]string, error) {
	codes := make([]string, n)
	buf := make([]byte, 4)
	for i := range codes {
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		codes[i] = hex.EncodeToString(buf)
	}
	return codes, nil
}

// SetMFAType は users.mfa_type を更新する ('totp' | 'email' | 'none')。
func (s *UserStore) SetMFAType(ctx context.Context, userID, mfaType string) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE users SET mfa_type = $2, updated_at = NOW() WHERE id = $1",
		userID, mfaType,
	)
	return err
}

// GetMFAType は users.mfa_type を返す。カラムが存在しない場合は 'totp' を返す。
func (s *UserStore) GetMFAType(ctx context.Context, userID string) (string, error) {
	var mfaType string
	err := s.pool.QueryRow(ctx,
		"SELECT COALESCE(mfa_type, 'totp') FROM users WHERE id = $1",
		userID,
	).Scan(&mfaType)
	if err != nil {
		return "totp", err
	}
	return mfaType, nil
}

// SetActive activates or deactivates a user.
func (s *UserStore) SetActive(ctx context.Context, id string, active bool) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE users SET is_active = $2, updated_at = NOW() WHERE id = $1",
		id, active,
	)
	return err
}

// UpdateFullName updates the display name of a user.
func (s *UserStore) UpdateFullName(ctx context.Context, id, fullName string) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE users SET full_name = $2, updated_at = NOW() WHERE id = $1",
		id, fullName,
	)
	return err
}

// UpdateRole changes the role of a user.
func (s *UserStore) UpdateRole(ctx context.Context, id, role string) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE users SET role = $2, updated_at = NOW() WHERE id = $1",
		id, role,
	)
	return err
}

// CountUsers returns the number of rows in users.
//
// ログインの env フォールバック（ADMIN_PASSWORD による管理者アカウント）が
// 「まだ誰も居ない初期セットアップ」に限られていることを確かめるために使います。
// SeedAdminUser がシードを行うかどうかの判定と同じ条件なので、両者が食い違わない
// ようにここに置いています。
func (s *UserStore) CountUsers(ctx context.Context) (int, error) {
	var count int
	if err := s.pool.QueryRow(ctx, "SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		return 0, fmt.Errorf("ユーザー数の取得に失敗しました: %w", err)
	}
	return count, nil
}

// SeedAdminUser creates admin@example.com if no users exist yet.
// Called once at startup; safe to call on every boot (no-op if user exists).
func SeedAdminUser(ctx context.Context, pool *pgxpool.Pool, password string) error {
	var count int
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		return fmt.Errorf("ユーザー数の取得に失敗しました: %w", err)
	}
	if count > 0 {
		return nil // already seeded
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("パスワードのハッシュ化に失敗しました: %w", err)
	}

	_, err = pool.Exec(ctx, `
		INSERT INTO users (email, password_hash, full_name, role, must_change_password, is_active)
		VALUES ('admin@example.com', $1, 'Administrator', 'admin', FALSE, TRUE)
		ON CONFLICT (email) DO NOTHING`,
		string(hash),
	)
	if err != nil {
		return fmt.Errorf("管理者ユーザーの作成に失敗しました: %w", err)
	}
	return nil
}

// ResetAdminPassword rewrites admin@example.com's password hash from
// ADMIN_PASSWORD, and clears any lockout. Returns the number of rows updated.
//
// **既定では呼ばれません**（cmd/api が ADMIN_PASSWORD_RESET=true のときだけ呼ぶ）。
//
// SeedAdminUser は users が空のときしか動かないので、一度でも運用が始まった環境では
// `.env` の ADMIN_PASSWORD を変えても DB のハッシュは変わりません。以前はログインの
// env フォールバックがその食い違いを覆い隠していましたが、フォールバックを初期
// セットアップ限定に戻したので、**DB のパスワードを知らない運用者が締め出されます**。
// その復旧手段がこれです。
//
// 毎回無条件に上書きしないのは、それをやると `.env` が DB より強くなり、画面から
// 変更したパスワードが再起動のたびに巻き戻るためです。明示的に頼まれたときだけ動きます。
func ResetAdminPassword(ctx context.Context, pool *pgxpool.Pool, password string) (int64, error) {
	if password == "" {
		return 0, fmt.Errorf("ADMIN_PASSWORD が空です")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return 0, fmt.Errorf("パスワードのハッシュ化に失敗しました: %w", err)
	}
	tag, err := pool.Exec(ctx, `
		UPDATE users
		SET password_hash = $1, failed_login_count = 0, locked_until = NULL, updated_at = NOW()
		WHERE email = 'admin@example.com'`,
		string(hash),
	)
	if err != nil {
		return 0, fmt.Errorf("管理者パスワードの再設定に失敗しました: %w", err)
	}
	return tag.RowsAffected(), nil
}

// SeedTestMFAUser creates an MFA(TOTP)-enabled user for E2E tests so the MFA
// login flow can be exercised. Intended ONLY for test/CI environments — gate the
// call behind an env flag and never enable it in production. The TOTP secret is a
// fixed valid base32 value; the E2E tests only assert that the MFA prompt appears
// and that an invalid code is rejected, so no valid code generation is required.
func SeedTestMFAUser(ctx context.Context, pool *pgxpool.Pool, email, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("MFAテストユーザーのパスワードハッシュ化に失敗しました: %w", err)
	}

	const totpSecret = "JBSWY3DPEHPK3PXP" // valid base32, fixed for tests
	_, err = pool.Exec(ctx, `
		INSERT INTO users (email, password_hash, full_name, role, must_change_password, is_active, mfa_enabled, mfa_secret, mfa_type)
		VALUES ($1, $2, 'MFA Test User', 'analyst', FALSE, TRUE, TRUE, $3, 'totp')
		ON CONFLICT (email) DO UPDATE
		   SET mfa_enabled = TRUE, mfa_secret = EXCLUDED.mfa_secret, mfa_type = 'totp', is_active = TRUE`,
		email, string(hash), totpSecret,
	)
	if err != nil {
		return fmt.Errorf("MFAテストユーザーの作成に失敗しました: %w", err)
	}
	return nil
}

// Pool は、パスワードの設定前にポリシーを確かめるために handlers が使います。
func (s *UserStore) Pool() *pgxpool.Pool { return s.pool }

// SetAdminLock は管理者によるロックを掛け外しする。tenantID の利用者でなければ何もせず
// false を返す（他テナントと存在しない利用者を区別しない）。
//
// 外すときは誤入力の自動ロック（failed_login_count・locked_until）も消す。管理者が
// 「解除」を押した後に、誤入力のロックで入れないままになるのを避けるため。
func (s *UserStore) SetAdminLock(ctx context.Context, userID, tenantID string, locked bool, by string) (bool, error) {
	var ct pgconn.CommandTag
	var err error
	if locked {
		ct, err = s.pool.Exec(ctx, `
			UPDATE users
			   SET admin_locked_at = COALESCE(admin_locked_at, NOW()),
			       admin_locked_by = COALESCE(admin_locked_by, $3),
			       updated_at = NOW()
			 WHERE id = $1::uuid AND tenant_id = $2::uuid`,
			userID, tenantID, by)
	} else {
		ct, err = s.pool.Exec(ctx, `
			UPDATE users
			   SET admin_locked_at = NULL, admin_locked_by = NULL,
			       failed_login_count = 0, locked_until = NULL,
			       updated_at = NOW()
			 WHERE id = $1::uuid AND tenant_id = $2::uuid`,
			userID, tenantID)
	}
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() > 0, nil
}

// RequirePasswordChange は次のログインでパスワードの変更を求める印を付ける。
// tenantID の利用者でなければ false。
func (s *UserStore) RequirePasswordChange(ctx context.Context, userID, tenantID string) (bool, error) {
	ct, err := s.pool.Exec(ctx, `
		UPDATE users SET must_change_password = TRUE, updated_at = NOW()
		 WHERE id = $1::uuid AND tenant_id = $2::uuid`,
		userID, tenantID)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() > 0, nil
}
