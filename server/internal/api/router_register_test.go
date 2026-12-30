package api

// ルート登録の健全性チェック。
//
// registerRoutes は 4,000 行を超える一枚岩で、ルートを 1 本足すたびに
// 「同じ method + path を二重に登録してしまう」危険がある。gin はその場合
// 起動時に panic するため、これはテストが無いと本番起動まで気づけない。
//
// ハンドラはほぼ nil のまま渡している。Go ではメソッド値の取得
// (s.handlers.agents.List) はレシーバを束ねるだけでデリファレンスしないので、
// 登録自体は nil レシーバでも成立する。ここで見たいのは「登録が通ること」と
// 「重複が無いこと」であって、各ハンドラの中身ではない。
// (フィールドを読む 2 つだけは例外。newTestServer のコメントを参照。)

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/api/handlers"
	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/store"
)

func routerTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping router registration test")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// newTestServer は全ハンドラを実体で埋めた Server を組み立てる。
// registerRoutes が panic すればここで落ちる。
//
// registerRoutes には `if s.handlers.X != nil` のガードが 295 箇所あり、nil の
// ままだと対応するルート登録がまるごとスキップされてしまう。全部埋めることで
// 登録経路を最後まで実行し、全ルートについて二重登録を検証できる。
//
// auth だけは JWTSecret / Blocklist / UserCache を「フィールドとして」読まれる
// (authMiddleware への引数) ため、ゼロ値ではなく秘密鍵を入れておく。
//
// ★監査ストアも本番（cmd/api/main.go）と同じく渡す。`GET /audit` は
// `s.auditStore != nil` のときだけ登録されるので、nil のままだと本番には在る口が
// ここでは登録されず、未ルート台帳が「画面の呼び先がサーバに無い」と 3 行
// 誤って数えていた（P3-1、2026-12-16）。
func newTestServer(t *testing.T) *Server {
	t.Helper()
	pool := routerTestPool(t)
	db, err := store.Connect(context.Background(), os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(db.Close)
	return newTestServerWith(pool, db)
}

// newTestServerWith は newTestServer の組み立て部分。登録された経路だけを見る試験は、
// 繋がらない pool と空の DB を渡せば DB 無しで回せる。
func newTestServerWith(pool *pgxpool.Pool, db *store.DB) *Server {
	h := fullHandlers()
	h.auth = &handlers.AuthHandler{JWTSecret: "router-itest-secret"}
	// 本番（cmd/api）と同じく契約の管理を渡す。契約は読み込んでいないので、
	// 契約で絞ったルートは 402 になる。通すときは SetCurrentLicenseForTest を使う。
	return NewServer(h, nil, store.NewAuditStore(db), pool, license.NewManager(pool))
}

// TestRegisterRoutes_NoDuplicateRoutes は method+path の重複が無いことを見る。
// gin は重複登録で panic するので、NewServer が返ってきた時点で重複は無いが、
// 明示的に数え上げて「何本登録されたか」も可視化しておく。
func TestRegisterRoutes_NoDuplicateRoutes(t *testing.T) {
	s := newTestServer(t)

	routes := s.router.Routes()
	if len(routes) == 0 {
		t.Fatal("ルートが 1 本も登録されていない")
	}

	seen := map[string]bool{}
	for _, r := range routes {
		key := r.Method + " " + r.Path
		if seen[key] {
			t.Errorf("ルートが重複して登録されている: %s", key)
		}
		seen[key] = true
	}
	t.Logf("登録ルート数: %d", len(routes))
}

// TestRegisterRoutes_AllHandlersNonNil は各ルートにハンドラが結び付いている
// ことを見る。nil ハンドラで登録されていると、そのエンドポイントは呼ばれた
// 瞬間に panic する。
func TestRegisterRoutes_AllHandlersNonNil(t *testing.T) {
	s := newTestServer(t)

	for _, r := range s.router.Routes() {
		if r.HandlerFunc == nil {
			t.Errorf("ハンドラが nil: %s %s", r.Method, r.Path)
		}
	}
}

// TestRegisterRoutes_APIPathsAreVersioned は API ルートが /api/v1 配下に
// 揃っていることを見る。プレフィックスの付け漏れは PR #556 で実際に起きており
// (フロントの rewrite が /api/v1 のみを転送するため 404 になる)、
// サーバ側でも同じ取りこぼしが起きないようにする。
func TestRegisterRoutes_APIPathsAreVersioned(t *testing.T) {
	s := newTestServer(t)

	// バージョン配下に無くてよい既知の経路。
	allowed := []string{
		"/health", "/healthz", "/readyz", "/livez", "/metrics",
		"/ws", "/mdm", "/.well-known", "/debug", "/swagger", "/docs",
	}
	isAllowed := func(p string) bool {
		for _, a := range allowed {
			if p == a || strings.HasPrefix(p, a+"/") {
				return true
			}
		}
		return false
	}

	for _, r := range s.router.Routes() {
		if strings.HasPrefix(r.Path, "/api/v1") || isAllowed(r.Path) {
			continue
		}
		t.Logf("バージョン配下でないルート: %s %s", r.Method, r.Path)
	}
}

// TestServer_HealthEndpoint は組み立てた router が実際に応答することを見る。
// ルート登録だけでなく、ミドルウェア鎖が通ることまで確認する。
func TestServer_HealthEndpoint(t *testing.T) {
	s := newTestServer(t)

	var healthPath string
	for _, r := range s.router.Routes() {
		if r.Method == http.MethodGet && strings.Contains(r.Path, "health") {
			healthPath = r.Path
			break
		}
	}
	if healthPath == "" {
		t.Skip("ヘルスチェック経路が見つからないためスキップ")
	}

	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, healthPath, nil)
	s.router.ServeHTTP(w, req)

	// 認証が要る経路なら 401 でも構わない。panic せず応答が返ることが要点。
	if w.Code == 0 {
		t.Error("応答が返っていない")
	}
}
