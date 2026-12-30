package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// 端末ごとの REST 用の秘密値 (X-Agent-Token)。
//
// agent 向けの REST は URL の :id を身元として使います。秘密値はその :id と
// 結び付いていて、DB には SHA-256 だけを置きます（migration 501）。

// AgentTokenState is what the REST authentication needs to know about an agent.
type AgentTokenState struct {
	Exists bool
	// Seen reports that the agent has been heard from at least once
	// (last_seen is set). Enroll and the gRPC heartbeat both set it, so every
	// real agent has it before it first comes to REST. A row nobody has heard
	// from was made by someone else on the agent's behalf — the public
	// /enrollment/request auto-approval makes such rows and hands their ID to
	// whoever asked — and migrate must not treat it as an agent waiting for
	// its secret.
	Seen     bool
	HasToken bool
	// TokenUsed reports that this agent has presented its token correctly at
	// least once (migration 518).
	//
	// **「持っている」と「使える」は別です。** api は秘密値を持たない端末に
	// ハートビートで 1 回だけ発行しますが、それを保存・提示できるのは
	// その仕組みを知っている版の端末だけです。古い版は受け取れないまま
	// 記録だけが残り、次からは「持っているのに出さない端末」になります。
	// 強制するかどうかは、発行の有無ではなくこちらで決めます。
	TokenUsed bool
	hash      string
}

// Matches reports whether presented is this agent's token, in constant time.
func (s AgentTokenState) Matches(presented string) bool {
	if !s.HasToken || presented == "" {
		return false
	}
	got := HashAgentRESTToken(presented)
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.hash)) == 1
}

// HashAgentRESTToken returns the stored form of a token.
func HashAgentRESTToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewAgentRESTToken returns a fresh 256-bit token.
func NewAgentRESTToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("agent token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// AgentRESTTokenState looks up whether the agent exists and holds a token.
// agentID must be a UUID; the caller (middleware.AgentRESTAuth) rejects
// anything else before asking.
func (s *AgentStore) AgentRESTTokenState(ctx context.Context, agentID string) (AgentTokenState, error) {
	var hash *string
	var usedAt *time.Time
	var seen bool
	err := s.pool.QueryRow(ctx,
		`SELECT rest_token_sha256, rest_token_used_at, last_seen IS NOT NULL FROM agents WHERE id = $1::uuid`,
		agentID).Scan(&hash, &usedAt, &seen)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentTokenState{}, nil
	}
	if err != nil {
		return AgentTokenState{}, fmt.Errorf("agent token state: %w", err)
	}
	st := AgentTokenState{Exists: true, Seen: seen, TokenUsed: usedAt != nil}
	if hash != nil && *hash != "" {
		st.HasToken, st.hash = true, *hash
	}
	return st, nil
}

// MarkAgentRESTTokenUsed records that the agent presented its token correctly.
//
// 一度書けばよいので、既に時刻が入っている行は触りません（ハートビートごとに
// 書き込むと、認証の経路が毎回 UPDATE を出すことになります）。
func (s *AgentStore) MarkAgentRESTTokenUsed(ctx context.Context, agentID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE agents SET rest_token_used_at = NOW()
		WHERE id = $1::uuid AND rest_token_used_at IS NULL`, agentID)
	if err != nil {
		return fmt.Errorf("mark agent token used: %w", err)
	}
	return nil
}

// IssueAgentRESTTokenIfAbsent issues a token to an agent that has none and
// returns it. It returns "" when the agent already holds one — issuance is
// once only, so a second caller (or a racing attacker) cannot replace it.
func (s *AgentStore) IssueAgentRESTTokenIfAbsent(ctx context.Context, agentID string) (string, error) {
	token, err := NewAgentRESTToken()
	if err != nil {
		return "", err
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE agents SET rest_token_sha256 = $2, rest_token_issued_at = NOW()
		WHERE id = $1::uuid AND rest_token_sha256 IS NULL`,
		agentID, HashAgentRESTToken(token))
	if err != nil {
		return "", fmt.Errorf("issue agent token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return "", nil
	}
	return token, nil
}

// IssueAgentRESTTokenUnlessUsed is the heartbeat's issuance: it issues a token
// to an agent that has none, and **issues a fresh one to an agent whose token was
// never presented** once reissueAfter has passed since it was issued. It returns
// "" when nothing was issued.
//
// **一度も使われていない秘密値は、持っていないのと同じです。** 発行は
// ハートビートの応答で行いますが、それを保存できるのは仕組みを知っている版の
// 端末だけです。古い版はそれを捨てたまま発行の記録だけが残り、その端末が後で
// 仕組みを持つ版へ上がっても、IssueAgentRESTTokenIfAbsent は二度と発行しません。
// 端末は秘密値を持てず、ハートビートは未認証のまま —— 申告した版も記録されず
// （画面は古い版のまま）、enforce に切り替えた瞬間に 401 で締め出されます。
// 2026-10-06、1.4.21 → 1.4.25 に上がった Windows 2 台が実際にこうなりました。
//
// 一度でも提示された秘密値（rest_token_used_at あり）は入れ替えません。
// 移行モードの未認証の呼び出しに、使われている秘密値を奪わせないためです。
// reissueAfter を置くのは、発行してから端末が初めて提示するまでの間に、
// 別の未認証の呼び出しが入れ替えてしまわないためです（正規の端末は次の
// ハートビートで提示するので、数十秒で used に移ります）。
func (s *AgentStore) IssueAgentRESTTokenUnlessUsed(ctx context.Context, agentID string, reissueAfter time.Duration) (string, error) {
	token, err := NewAgentRESTToken()
	if err != nil {
		return "", err
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE agents SET rest_token_sha256 = $2, rest_token_issued_at = NOW()
		WHERE id = $1::uuid
		  AND (rest_token_sha256 IS NULL
		       OR (rest_token_used_at IS NULL
		           AND (rest_token_issued_at IS NULL
		                OR rest_token_issued_at < NOW() - make_interval(secs => $3))))`,
		agentID, HashAgentRESTToken(token), reissueAfter.Seconds())
	if err != nil {
		return "", fmt.Errorf("issue agent token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return "", nil
	}
	return token, nil
}

// RotateAgentRESTToken issues a new token to the agent, replacing any it held,
// and returns it. Used by enrollment, which is authorised by the enrollment
// token: an agent that enrolls again (a retry after it never saved the answer,
// or a reinstall) must come away holding a token, and IssueAgentRESTTokenIfAbsent
// would hand it nothing. Returns an error when the row does not exist.
func (s *AgentStore) RotateAgentRESTToken(ctx context.Context, agentID string) (string, error) {
	token, err := NewAgentRESTToken()
	if err != nil {
		return "", err
	}
	// **入れ替えたら「使えた」印は消す。** 新しい秘密値を提示できるとは限らない
	// （古い版の端末も `--enroll` で入れ替えを起こせる）。印を引き継ぐと、
	// 入れ替えた瞬間からその端末は提示できない秘密値で強制され、永久に 401 に
	// なる —— 2026-10-05 に発行側で起きたのと同じ形（migration 518）。
	tag, err := s.pool.Exec(ctx, `
		UPDATE agents SET rest_token_sha256 = $2, rest_token_issued_at = NOW(),
		                  rest_token_used_at = NULL
		WHERE id = $1::uuid`, agentID, HashAgentRESTToken(token))
	if err != nil {
		return "", fmt.Errorf("rotate agent token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return "", fmt.Errorf("rotate agent token: agent %s is not registered", agentID)
	}
	return token, nil
}
