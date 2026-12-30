package store_test

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"

	"github.com/edr-platform/server/internal/srcscan"
)

// TestCertRenewalCoversUnrecordedExpiry_Source ties the two halves of one
// invariant together **without needing a database**, because the behavioural
// test below skips entirely when TEST_DATABASE_URL is unset (which is how CI
// runs `go test ./...`), and a check that skips cannot defend anything.
//
// 不変条件: **証明書を渡したのに期限を記録し損ねる経路があるなら、更新の
// 選抜はその行を拾わなければならない。** Enroll は `UpdateCertExpiry` の失敗を
// 警告に留めて先へ進む（証明書はもう端末に渡っているので、そこで失敗を返すと
// 端末が証明書を失う）。その結果 `cert_issued_at` は立っているのに
// `cert_not_after` が NULL の行が残る。`ListExpiringAgents` が
// `cert_not_after IS NOT NULL` だけを見ていた間、**その端末は一度も更新されずに
// 黙って切れた**（遅延ではなく恒久的な除外）。
//
// 片側だけを元に戻すとこのテストが落ちる。
func TestCertRenewalCoversUnrecordedExpiry_Source(t *testing.T) {
	agentsGo := readSourceOrFail(t, "agents.go")
	handlerGo := readSourceOrFail(t, "../ingestion/handler.go")

	// ── 前提の側: Enroll の期限記録は落ちても致命ではない ──────────────
	// （致命に変わったなら NULL の行は生まれないので、下の要求は不要になる。
	//   そのときはこのテストごと見直すこと。「警告に留める」を消しただけで
	//   緑になってしまわないよう、両方を実際に確かめる。）
	expiryWriteIsBestEffort := strings.Contains(handlerGo, "UpdateCertExpiry") &&
		regexp.MustCompile(`UpdateCertExpiry\([^)]*\)[^}]*?slog\.Warn`).MatchString(handlerGo)
	if !expiryWriteIsBestEffort {
		t.Skip("Enroll no longer continues past an UpdateCertExpiry failure; " +
			"re-check whether cert_not_after can still be NULL after issuing a cert")
	}

	// ── 要求の側: 選抜は「発行済みなのに期限が未記録」を含む ────────────
	query := extractFuncBody(t, agentsGo, "func (s *AgentStore) ListExpiringAgents(")
	// **SQL コメントを落としてから照合する。** 落とさないと、条件を
	// `-- ...` でコメントアウトしただけの変異を「条件は有る」と読んで緑を出す
	// （このゲートを書いた直後、実際にその変異で緑になった）。
	normalized := strings.Join(strings.Fields(stripSQLComments(query)), " ")

	if !strings.Contains(normalized, "cert_not_after IS NULL AND cert_issued_at IS NOT NULL") {
		t.Errorf("ListExpiringAgents は「発行済みなのに cert_not_after が未記録」の行を選んでいない。\n"+
			"この条件が無いと、Enroll が期限を記録し損ねた端末は一度も更新されずに黙って切れる。\n"+
			"いまの問い合わせ:\n%s", query)
	}
	// NULL を含めたのに ORDER BY が NULL を落とさないこと（NULLS FIRST/LAST の
	// どちらでもよいが、既定の ASC は NULL を最後に置くだけで落とさないので
	// ここは並び順の明示があるかだけを見る）。
	if strings.Contains(normalized, "ORDER BY cert_not_after") &&
		!strings.Contains(normalized, "NULLS") {
		t.Errorf("cert_not_after の NULL を含めたのに ORDER BY で NULL の扱いが明示されていない:\n%s", query)
	}
}

// TestListExpiringAgents_UnrecordedExpiry is the behavioural half: against the
// real schema, a row that was issued a certificate but has no recorded expiry
// is returned for renewal, a heartbeat-only row is not, and a retired host is
// not.
func TestListExpiringAgents_UnrecordedExpiry(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	// 発行済み・期限未記録・稼働中 → 拾われるべき
	issued := uuidNewStr()
	// ハートビートだけで出来た行（発行記録なし）→ 拾われない
	heartbeatOnly := uuidNewStr()
	// 発行済み・期限未記録だが退役扱い → 拾われない
	retired := uuidNewStr()
	// 期限が先すぎる行 → 拾われない（窓の判定が壊れていないことの対照）
	farFuture := uuidNewStr()

	for _, id := range []string{issued, heartbeatOnly, retired, farFuture} {
		t.Cleanup(func() { _, _ = db.Pool().Exec(ctx, "DELETE FROM agents WHERE id=$1", id) })
	}

	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	const ins = `INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at,
	                                 cert_issued_at, cert_not_after)
	             VALUES ($1::uuid, $2, 'linux', $3, NOW(), NOW(), $4, $5)`
	now := time.Now()
	mustExec(ins, issued, "unrecorded-expiry", "online", now, nil)
	mustExec(ins, heartbeatOnly, "heartbeat-only", "online", nil, nil)
	mustExec(ins, retired, "retired-host", "inactive", now, nil)
	mustExec(ins, farFuture, "far-future", "online", now, now.AddDate(5, 0, 0))

	got, err := s.ListExpiringAgents(ctx, 30)
	if err != nil {
		t.Fatalf("ListExpiringAgents: %v", err)
	}
	seen := map[string]*store.ExpiringAgentRow{}
	for _, r := range got {
		seen[r.ID] = r
	}

	row, ok := seen[issued]
	if !ok {
		t.Fatalf("発行済みなのに期限が未記録の端末が更新対象に入っていない (id=%s)。"+
			"この端末は一度も更新されずに切れる", issued)
	}
	if !row.ExpiryUnknown() {
		t.Errorf("期限未記録の行の CertNotAfter が零値でない: %v", row.CertNotAfter)
	}
	if _, ok := seen[heartbeatOnly]; ok {
		t.Errorf("証明書を渡していない（ハートビートだけの）行を更新対象にしている (id=%s)", heartbeatOnly)
	}
	if _, ok := seen[retired]; ok {
		t.Errorf("退役扱い(inactive)の行を更新対象にしている (id=%s)", retired)
	}
	if _, ok := seen[farFuture]; ok {
		t.Errorf("期限が5年先の行を30日の窓で拾っている (id=%s)", farFuture)
	}
}

// stripSQLComments removes `-- …` to end of line, so a condition that was
// commented out does not read as present.
func stripSQLComments(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

func readSourceOrFail(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return srcscan.Code(b)
}

// extractFuncBody returns the source from the given function signature up to
// the next top-level func, so a check cannot accidentally match a different
// function's text.
func extractFuncBody(t *testing.T, src, signature string) string {
	t.Helper()
	i := strings.Index(src, signature)
	if i < 0 {
		t.Fatalf("関数が見つからない: %s（改名されたなら、このゲートの対象も直すこと）", signature)
	}
	rest := src[i+len(signature):]
	if j := strings.Index(rest, "\nfunc "); j >= 0 {
		rest = rest[:j]
	}
	return signature + rest
}
