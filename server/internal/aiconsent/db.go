package aiconsent

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RereadInterval は同意を DB から読み直す間隔。
//
// ★**同意の取り消しは、別プロセスの経路へ最長でこの時間だけ遅れて届く。**
// 検知エンジン（cmd/detection）は api と別プロセスなので、api で同意を変えても
// そちらの写しは捨てられない。同じプロセスの中では license.Manager.SetAIExternalOptin
// が Forget を呼ぶので、次の 1 件から効く。値を変えたら .env.example の注記も直すこと。
const RereadInterval = 30 * time.Second

// DBGate は license_info.ai_external_optin を読んで答える Gate。
//
// license.Manager の current（HTTP の門 RequireAIOptIn が見る）とは別に持つ ——
// current は一度読めば作り直すまで残るので、別プロセスでは取り消しが届かない。
// また license パッケージは公開版で差し替わる（scripts/public-snapshot の overlay）が、
// このパッケージは両方の版に入るので、検知エンジンはここだけに依存すればよい。
type DBGate struct {
	mu   sync.Mutex
	val  bool
	at   time.Time
	read func(ctx context.Context) (bool, error)
}

var (
	gatesMu sync.Mutex
	gates   = map[*pgxpool.Pool]*DBGate{}
)

// ForPool は pool ごとに 1 つの DBGate を返す（同じプロセスの経路は写しを共有し、
// Forget が全経路に効く）。pool が nil なら常に「同意なし」と答える。
func ForPool(pool *pgxpool.Pool) *DBGate {
	gatesMu.Lock()
	defer gatesMu.Unlock()
	if g, ok := gates[pool]; ok {
		return g
	}
	g := &DBGate{read: func(ctx context.Context) (bool, error) { return ReadOptin(ctx, pool) }}
	gates[pool] = g
	return g
}

// Allowed は Gate の形をしている（メソッド値をそのまま SetConsent へ渡せる）。
//
// **読めなかったら false**（送らない側）。その結果は写しに残さず、次の呼びで
// 読み直す —— 一時的な DB の失敗で 30 秒止めるより、次の 1 件で戻るほうがよい。
// 送らなかった回は呼ぶ側の Check が数える。
func (g *DBGate) Allowed(ctx context.Context) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.at.IsZero() && time.Since(g.at) < RereadInterval {
		return g.val
	}
	v, err := g.read(ctx)
	if err != nil {
		slog.Warn("aiconsent: AI 外部送信の同意を読めませんでした。送らない側に倒します", "error", err)
		g.at = time.Time{}
		return false
	}
	g.val, g.at = v, time.Now()
	return v
}

// Forget は写しを捨てる（同じプロセスで同意を変えたとき）。
func (g *DBGate) Forget() {
	g.mu.Lock()
	g.at = time.Time{}
	g.mu.Unlock()
}

// ReadOptin は license_info.ai_external_optin を 1 回読む（写しを使わない）。
//
// ★**検知エンジンは edr_detect 役で繋ぐ。** migration 562 は license_info を
// edr_detect から丸ごと外していた（license_key を持つ表なので）。同意の列だけを
// 読めるようにしたのが migration 598。読む列を足すなら 598 と同じ形で列ごとに許し、
// cmd/detection/detect_role_db_test.go がこの関数を edr_detect で呼んで確かめる。
// 読めないと同意しても**永久に送らない**（読めない＝同意なしに倒すので、壊れても
// 黙って止まるだけで、外へは出ない向き）。
func ReadOptin(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	if pool == nil {
		return false, errors.New("DB が結線されていません")
	}
	var v bool
	err := pool.QueryRow(ctx,
		`SELECT COALESCE(ai_external_optin, FALSE) FROM license_info WHERE id=1`).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		// ライセンスの行が無い＝誰も同意していない。失敗ではない。
		return false, nil
	}
	return v, err
}
