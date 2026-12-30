package middleware

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/store/dbtest"
)

// 送り手が選べるバイトで、監査の行を消せないこと。
//
// 本物の HTTP で送る。httptest.NewRequest では、受信側の net/http が
// このバイトを通すかどうかが分からない。
func TestAuditRowSurvivesInvalidBytesFromTheClient(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	ctx := context.Background()
	pool, err := dbtest.NewSystemPool(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)

	mark := "/ib-" + uuid.NewString()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM audit_logs WHERE path LIKE $1`, mark+"%")
	})

	written := make(chan struct{}, 1)
	a := &AuditLogger{pool: pool}
	a.logFn = func(ctx context.Context, e AuditEntry) {
		a.log(ctx, e)
		written <- struct{}{}
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(a.Middleware())
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)

	for i, tc := range []struct{ name, route, target, agent, wantURI, wantAgent string }{
		{"普通の要求", "/x", "/x", "curl/8.0", "/x", "curl/8.0"},
		{"User-Agent", "/x", "/x", "curl\xff", "/x", `curl\xff`},
		{"クエリ", "/x", "/x?q=\xe6\xa4", "curl", `/x?q=\xe6\xa4`, "curl"},
		{"経路", "/*any", "/\xff", "curl", `/\xff`, "curl"},
		{"ログインの経路", "/auth/login", "/auth/login", "\xfe", "/auth/login", `\xfe`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := fmt.Sprintf("%s-%d", mark, i)
			r.POST(base+tc.route, func(c *gin.Context) { c.Status(http.StatusOK) })

			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_, _ = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nUser-Agent: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
				base+tc.target, tc.agent)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("要求がハンドラに届いていない（%d）。この検査は何も測っていない", resp.StatusCode)
			}
			select {
			case <-written:
			case <-time.After(10 * time.Second):
				t.Fatal("監査の書き込みが終わらない")
			}

			var uri, agent string
			if err := pool.QueryRow(ctx, `SELECT request_uri, user_agent FROM audit_logs WHERE path = $1`,
				base+tc.route).Scan(&uri, &agent); err != nil {
				t.Fatalf("操作は成功したのに監査の行が無い: %v", err)
			}
			if uri != base+tc.wantURI || agent != tc.wantAgent {
				t.Errorf("request_uri=%q user_agent=%q", uri, agent)
			}
		})
	}
}
