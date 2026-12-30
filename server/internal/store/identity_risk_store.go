package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// コンソール利用者のリスク採点。
//
// **この画面が扱うのは `users` 表 —— つまり SOC のコンソール利用者**であって、
// 端末や AD の ID ではありません。採点はその表に実際に入っている列だけから
// 組み立てます。
//
//	no_mfa         users.mfa_enabled = false
//	stale_account  users.last_login が NULL、または staleAfter より古い
//	failed_logins  users.failed_login_count >= failedLoginThreshold
//	privileged     users.role = 'admin'
//	unusual_hours  user_sessions.created_at が業務時間外に偏っている
//
// **`lateral_movement` は出しません。** 画面の型にはありますが、コンソール
// 利用者の横展開を示す列はどこにもありません（`alerts` が持つ利用者は
// assigned_to / resolved_by、つまり対応した SOC 担当者です）。採点に混ぜると、
// 「評価した結果 0 点」と「そもそも評価していない」が同じ顔になります。
type IdentityRiskStore struct {
	pool *pgxpool.Pool
}

func NewIdentityRiskStore(pool *pgxpool.Pool) *IdentityRiskStore {
	return &IdentityRiskStore{pool: pool}
}

const (
	// staleAfter は「久しく使われていない」と見なす境目。
	staleAfter = 90 * 24 * time.Hour
	// failedLoginThreshold は失敗回数の境目。system_settings の
	// max_login_attempts と同じ既定値に合わせてある。
	failedLoginThreshold = 5
	// businessStart/End は「業務時間」。**サーバの時刻帯で判定している**ので、
	// 応答にもそう書いて返す（画面が「深夜」と言い切らないように）。
	businessStart = 8
	businessEnd   = 20
	// unusualHoursMin は業務時間外の判定に要る最小のログイン数。
	// 1 回で「常に時間外」と言わないため。
	unusualHoursMin = 3
	// unusualHoursRatio は時間外の割合の境目。
	unusualHoursRatio = 0.3
)

// RiskFactorWeights は各要因の重み。合計が 100 である必要はない ——
// スコアは 0..100 に丸める。
type RiskFactorWeights struct {
	NoMFA        int `json:"no_mfa"`
	StaleAccount int `json:"stale_account"`
	FailedLogins int `json:"failed_logins"`
	Privileged   int `json:"privileged"`
	UnusualHours int `json:"unusual_hours"`
}

// DefaultRiskWeights は画面の FACTOR_WEIGHTS と同じ既定値。
func DefaultRiskWeights() RiskFactorWeights {
	return RiskFactorWeights{
		NoMFA: 25, StaleAccount: 15, FailedLogins: 20,
		Privileged: 15, UnusualHours: 10,
	}
}

// LoginEntry は user_sessions の 1 行。
//
// **成功したログインしか入りません。** セッションは認証が通ったときにだけ
// 作られるので、失敗の一覧はここからは作れない（失敗は users の通算回数
// だけが残る）。応答でもそう名乗る。
type LoginEntry struct {
	Timestamp string `json:"timestamp"`
	IP        string `json:"ip"`
	Device    string `json:"device"`
	Success   bool   `json:"success"`
}

// RiskUser は 1 人分の採点結果。
type RiskUser struct {
	ID                string       `json:"id"`
	Username          string       `json:"username"`
	Email             string       `json:"email"`
	Role              string       `json:"role"`
	RiskScore         int          `json:"risk_score"`
	RiskFactors       []string     `json:"risk_factors"`
	LastLogin         *string      `json:"last_login"`
	Status            string       `json:"status"`
	LoginHistory      []LoginEntry `json:"login_history"`
	FailedLoginCount  int          `json:"failed_login_count"`
	SessionsCounted   int          `json:"sessions_counted"`
	OffHoursSessions  int          `json:"off_hours_sessions"`
	NotEvaluated      []string     `json:"not_evaluated"`
	HistoryIsSuccess  bool         `json:"history_is_successful_logins_only"`
	BusinessHoursNote string       `json:"business_hours_note"`
}

// ListRiskUsers scores every console user.
func (s *IdentityRiskStore) ListRiskUsers(ctx context.Context, w RiskFactorWeights) ([]RiskUser, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT u.id::text,
		       COALESCE(u.full_name, ''),
		       u.email,
		       COALESCE(u.role, ''),
		       COALESCE(u.mfa_enabled, FALSE),
		       u.last_login,
		       COALESCE(u.failed_login_count, 0),
		       COALESCE(u.is_active, TRUE),
		       u.locked_until
		FROM users u
		ORDER BY u.email`)
	if err != nil {
		return nil, fmt.Errorf("利用者一覧: %w", err)
	}
	defer rows.Close()

	type raw struct {
		id, fullName, email, role string
		mfaEnabled, isActive      bool
		lastLogin, lockedUntil    *time.Time
		failedLogins              int
	}
	var users []raw
	for rows.Next() {
		var r raw
		if err := rows.Scan(&r.id, &r.fullName, &r.email, &r.role,
			&r.mfaEnabled, &r.lastLogin, &r.failedLogins, &r.isActive, &r.lockedUntil); err != nil {
			return nil, fmt.Errorf("走査: %w", err)
		}
		users = append(users, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("行の反復: %w", err)
	}

	now := time.Now()
	out := make([]RiskUser, 0, len(users))
	for _, r := range users {
		history, offHours, err := s.loginHistory(ctx, r.id)
		if err != nil {
			return nil, err
		}

		var factors []string
		score := 0
		add := func(name string, weight int) {
			factors = append(factors, name)
			score += weight
		}

		if !r.mfaEnabled {
			add("no_mfa", w.NoMFA)
		}
		if r.lastLogin == nil || now.Sub(*r.lastLogin) > staleAfter {
			add("stale_account", w.StaleAccount)
		}
		if r.failedLogins >= failedLoginThreshold {
			add("failed_logins", w.FailedLogins)
		}
		if r.role == "admin" {
			add("privileged", w.Privileged)
		}
		if len(history) >= unusualHoursMin &&
			float64(offHours)/float64(len(history)) >= unusualHoursRatio {
			add("unusual_hours", w.UnusualHours)
		}

		if score > 100 {
			score = 100
		}
		if score < 0 {
			score = 0
		}

		status := "active"
		switch {
		case r.lockedUntil != nil && r.lockedUntil.After(now):
			status = "locked"
		case !r.isActive:
			status = "disabled"
		}

		var lastLogin *string
		if r.lastLogin != nil {
			v := r.lastLogin.Format(time.RFC3339)
			lastLogin = &v
		}

		name := r.fullName
		if name == "" {
			name = r.email
		}

		if factors == nil {
			factors = []string{}
		}
		out = append(out, RiskUser{
			ID: r.id, Username: name, Email: r.email, Role: r.role,
			RiskScore: score, RiskFactors: factors,
			LastLogin: lastLogin, Status: status,
			LoginHistory:     history,
			FailedLoginCount: r.failedLogins,
			SessionsCounted:  len(history),
			OffHoursSessions: offHours,
			// **測っていないものを名指しで返す。** 画面が「該当なし」と
			// 「評価対象外」を書き分けられるようにするため。
			NotEvaluated:      []string{"lateral_movement", "department"},
			HistoryIsSuccess:  true,
			BusinessHoursNote: fmt.Sprintf("業務時間は %d:00–%d:00（サーバの時刻帯）で判定", businessStart, businessEnd),
		})
	}
	return out, nil
}

// loginHistory returns recent successful sessions and how many began
// outside business hours.
func (s *IdentityRiskStore) loginHistory(ctx context.Context, userID string) ([]LoginEntry, int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT created_at,
		       COALESCE(host(ip_address), ''),
		       COALESCE(user_agent, '')
		FROM user_sessions
		WHERE user_id = $1::uuid
		  AND created_at >= NOW() - INTERVAL '90 days'
		ORDER BY created_at DESC
		LIMIT 50`, userID)
	if err != nil {
		return nil, 0, fmt.Errorf("ログイン履歴: %w", err)
	}
	defer rows.Close()

	history := []LoginEntry{}
	offHours := 0
	for rows.Next() {
		var at time.Time
		var ip, ua string
		if err := rows.Scan(&at, &ip, &ua); err != nil {
			return nil, 0, fmt.Errorf("履歴の走査: %w", err)
		}
		if h := at.Hour(); h < businessStart || h >= businessEnd {
			offHours++
		}
		history = append(history, LoginEntry{
			Timestamp: at.Format(time.RFC3339),
			IP:        ip,
			Device:    ua,
			// user_sessions は認証が通ったときにしか作られない。
			Success: true,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("履歴の反復: %w", err)
	}
	return history, offHours, nil
}

// riskWeightsKey は system_settings 上の鍵。
const riskWeightsKey = "identity_risk_weights"

// GetWeights reads the saved weights, falling back to the defaults.
//
// **行が無いことと、読めないことを分ける。**
//
// ここは `if err != nil { return DefaultRiskWeights(), nil }` と書いていた。
// 一度も保存していない状態（`pgx.ErrNoRows`）も、接続が切れた・権限が無い・
// 表が無いも、**すべて「既定値で成功」になる。** 保存した重みが読めなく
// なっても画面には既定値が並ぶだけで、誰も気づけない。
//
// 行が無いのは失敗ではないので既定値で返す。それ以外は既定値を添えて
// **エラーも返す** —— 呼び出し側は採点を続けられるが、そのことを画面に
// 出せる。
func (s *IdentityRiskStore) GetWeights(ctx context.Context) (RiskFactorWeights, error) {
	var data []byte
	err := s.pool.QueryRow(ctx,
		`SELECT value FROM system_settings WHERE key = $1`, riskWeightsKey).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultRiskWeights(), nil
	}
	if err != nil {
		return DefaultRiskWeights(), fmt.Errorf("重みを読めません: %w", err)
	}
	w := DefaultRiskWeights()
	if err := json.Unmarshal(data, &w); err != nil {
		// 壊れた値は既定値で上書きせず、壊れていると言う。黙って既定値に
		// 戻すと、保存したはずの重みが消えたことに誰も気づけない。
		return DefaultRiskWeights(), fmt.Errorf("保存されている重みを読めません: %w", err)
	}
	return w, nil
}

// SaveWeights stores the weights.
func (s *IdentityRiskStore) SaveWeights(ctx context.Context, w RiskFactorWeights, updatedBy string) error {
	data, err := json.Marshal(w)
	if err != nil {
		return fmt.Errorf("重みの符号化: %w", err)
	}
	var by any
	if updatedBy != "" {
		by = updatedBy
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO system_settings (key, value, description, updated_at, updated_by)
		VALUES ($1, $2::jsonb, $3, NOW(), $4::uuid)
		ON CONFLICT (key) DO UPDATE
		   SET value = EXCLUDED.value, updated_at = NOW(), updated_by = EXCLUDED.updated_by`,
		riskWeightsKey, string(data), "ID リスク採点の要因ごとの重み", by)
	if err != nil {
		return fmt.Errorf("重みの保存: %w", err)
	}
	return nil
}
