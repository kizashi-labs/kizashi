package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// 監査の控えを取ることで、ハンドラに届く本文が変わってはいけない。
//
// 以前は先頭 4,096 バイトを読んだあと、**本文をその 4,096 バイトで置き換えて
// いた**ので、それより長い本文は黙って途中で切れてハンドラに届いていた
// （JSON なら 400、生のテキストなら途中までの内容で成功する）。

type passthroughResult struct {
	body   string // ハンドラが読めた本文
	err    error  // ハンドラが読んだときのエラー
	closed bool   // 元の本文の Close まで届いたか
	entry  AuditEntry
}

type closeSpy struct {
	io.Reader
	closed *bool
}

func (s closeSpy) Close() error { *s.closed = true; return nil }

// runPassthrough は router.go と同じ順（MaxBytesReader → 監査）で本文を流す。
func runPassthrough(t *testing.T, path string, body io.Reader, limit int64, prepare ...func(*http.Request)) passthroughResult {
	t.Helper()
	gin.SetMode(gin.TestMode)

	var res passthroughResult
	entries := make(chan AuditEntry, 1)
	a := &AuditLogger{logFn: func(_ context.Context, e AuditEntry) { entries <- e }}

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		c.Next()
	})
	r.Use(a.Middleware())
	r.POST("/*any", func(c *gin.Context) {
		b, err := io.ReadAll(c.Request.Body)
		res.body, res.err = string(b), err
		_ = c.Request.Body.Close()
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.Body = closeSpy{Reader: body, closed: &res.closed}
	req.ContentLength = -1
	for _, f := range prepare {
		f(req)
	}
	r.ServeHTTP(httptest.NewRecorder(), req)
	res.entry = <-entries
	return res
}

// patterned は位置ごとに違う内容を作る（重複や入れ替わりも見分けるため）。
func patterned(n int) string {
	var sb strings.Builder
	for i := 0; sb.Len() < n; i++ {
		sb.WriteString(strings.Repeat(string(rune('a'+i%26)), i%7+1))
	}
	return sb.String()[:n]
}

const routerBodyLimit = 10 << 20 // router.go の MaxBytesReader と同じ

func TestAuditMiddleware_HandlerReceivesTheWholeBody(t *testing.T) {
	for _, path := range []string{"/api/v1/rules/import", "/api/v1/auth/login"} {
		for _, n := range []int{0, 1, 4095, 4096, 4097, 10_000, 1 << 20, routerBodyLimit} {
			want := patterned(n)
			res := runPassthrough(t, path, strings.NewReader(want), routerBodyLimit)
			if res.err != nil {
				t.Errorf("%s %d バイト: 上限以内なのに読めない: %v", path, n, res.err)
			}
			if res.body != want {
				t.Errorf("%s %d バイト: ハンドラに届いた本文が違う（%d バイト）",
					path, n, len(res.body))
			}
			if !res.closed {
				t.Errorf("%s %d バイト: Close が元の本文に届いていない", path, n)
			}
		}
	}
}

// 上限超過は「短い本文」ではなくエラーとしてハンドラに届くこと。
func TestAuditMiddleware_BodyLimitErrorReachesTheHandler(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int64
		size  int
	}{
		{"控えより後ろで超える", routerBodyLimit, routerBodyLimit + 1},
		{"控えを読む途中で超える", 100, 101},
		{"控えの境目で超える", 4096, 4097},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runPassthrough(t, "/api/v1/rules/import", strings.NewReader(patterned(tc.size)), tc.limit)
			var tooLarge *http.MaxBytesError
			if !errors.As(res.err, &tooLarge) {
				t.Fatalf("MaxBytesError が届いていない: err=%v（%d バイト読めた）", res.err, len(res.body))
			}
			if tooLarge.Limit != tc.limit || int64(len(res.body)) != tc.limit {
				t.Errorf("上限 %d に対し Limit=%d、読めたのは %d バイト", tc.limit, tooLarge.Limit, len(res.body))
			}
		})
	}
}

// failOnce は 1 度だけエラーを返し、次からは EOF を返す。
// 控えを取る側がエラーを捨てると、ハンドラには「正常に終わった短い本文」に見える。
type failOnce struct {
	data io.Reader
	err  error
}

func (f *failOnce) Read(p []byte) (int, error) {
	n, err := f.data.Read(p)
	if err == io.EOF && f.err != nil {
		err, f.err = f.err, nil
	}
	return n, err
}

func TestAuditMiddleware_ReadErrorWhilePeekingIsNotSwallowed(t *testing.T) {
	body := &failOnce{data: strings.NewReader(`{"a":1}`), err: io.ErrUnexpectedEOF}
	res := runPassthrough(t, "/api/v1/rules/import", body, routerBodyLimit)
	if res.body != `{"a":1}` || !errors.Is(res.err, io.ErrUnexpectedEOF) {
		t.Fatalf("途中で切れた受信が正常終了に見えている: body=%q err=%v", res.body, res.err)
	}
}

// 控えは先頭だけなので、4KB を超える JSON は**途中で切れた形**で
// redactAuditBody に届く。JSON として読めないので、項目名を見て値を伏せる
// 通常の道は通らない。そのときも秘密の値を残さないこと。
func TestAuditMiddleware_CutJSONNeverStoresSecretValues(t *testing.T) {
	const secret = "S3cretValue"
	pad := strings.Repeat("x", 5000)
	for _, key := range []string{
		"password", "api_key", "enrollment_token",
		// 綴りが password / token などを含まない秘密（secretfield が知っている）
		"routing_key", "webhook_url", "url",
	} {
		for name, body := range map[string]string{
			"先頭":     `{"` + key + `":"` + secret + `","pad":"` + pad + `"}`,
			"入れ子":    `{"config":{"` + key + `":"` + secret + `"},"pad":"` + pad + `"}`,
			"配列の中":   `[{"` + key + `":"` + secret + `"},"` + pad + `"]`,
			"切れ目を跨ぐ": `{"pad":"` + pad[:4070-len(key)] + `","` + key + `":"` + secret + secret + `","z":"` + pad + `"}`,
		} {
			res := runPassthrough(t, "/api/v1/admin/notifications", strings.NewReader(body), routerBodyLimit)
			if res.body != body {
				t.Errorf("%s/%s: ハンドラに全文が届いていない（%d / %d バイト）", key, name, len(res.body), len(body))
			}
			if strings.Contains(res.entry.RequestBody, "S3cret") {
				t.Errorf("%s/%s: 秘密の値が監査ログに残る: %.200q", key, name, res.entry.RequestBody)
			}
		}
	}
}

// 切れた本文でも「どの項目を送ったか」は読め、JSON として妥当なままであること。
func TestAuditMiddleware_CutJSONKeepsFieldNames(t *testing.T) {
	body := `{"name":"n","config":{"inner":[1,{"deep":2}]},"rules":"` + strings.Repeat("x", 5000) + `","after":1}`
	res := runPassthrough(t, "/api/v1/rules/import", strings.NewReader(body), routerBodyLimit)
	if want := `{"_truncated":true,"_fields":["config","name","rules"]}`; res.entry.RequestBody != want {
		t.Errorf("控え: got %q want %q", res.entry.RequestBody, want)
	}

	// 項目が多くて一覧も上限を超えるとき
	var sb strings.Builder
	sb.WriteString(`{"first":1`)
	for i := 0; sb.Len() < 5000; i++ {
		sb.WriteString(`,"field_` + patterned(i%20+1) + `":1`)
	}
	sb.WriteString(`}`)
	res = runPassthrough(t, "/api/v1/rules/import", strings.NewReader(sb.String()), routerBodyLimit)
	if len(res.entry.RequestBody) > auditBodyLimit || !json.Valid([]byte(res.entry.RequestBody)) {
		t.Errorf("控えが上限を超えたか JSON として壊れている（%d バイト）: %q", len(res.entry.RequestBody), res.entry.RequestBody)
	}
}
