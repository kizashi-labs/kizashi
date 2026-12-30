package store

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAuditTextKeepsEveryByteReadable(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"curl/8.0":               "curl/8.0",
		"検知\n\t<x>":              "検知\n\t<x>",
		"\ufffd":                 "\ufffd", // 正しく符号化された U+FFFD は不正ではない
		"x\xff":                  `x\xff`,
		"a\x00b":                 `a\x00b`,
		"検\xe6\xa4":              `検\xe6\xa4`, // 文字の途中で切れた形
		"\xed\xa0\x80":           `\xed\xa0\x80`,
		"\xffcurl\x00検知\xc3\x28": `\xffcurl\x00検知\xc3(`,
	} {
		if got := AuditText(in); got != want {
			t.Errorf("AuditText(%q) = %q（want %q）", in, got, want)
		}
	}
}

func TestAuditDetailsReplacesOnlyNUL(t *testing.T) {
	for in, want := range map[string]string{
		"a\x00\x00b":  `{"k":"a\\x00\\x00b"}`,
		`a\u0000`:     `{"k":"a\\u0000"}`, // 文字としての \u0000。NUL ではない
		"a\\\x00":     `{"k":"a\\\\x00"}`,
		"検知\x01\"<x>": `{"k":"検知\u0001\"\u003cx\u003e"}`,
	} {
		if got := AuditDetails(map[string]interface{}{"k": in}); got != want {
			t.Errorf("AuditDetails(%q) = %v（want %s）", in, got, want)
		}
	}
	if got := AuditDetails(map[string]interface{}{"\x00": []string{"\x00"}}); got != `{"\\x00":["\\x00"]}` {
		t.Errorf("キーと配列の中の NUL が残る: %v", got)
	}
	if got := AuditDetails(nil); got != nil {
		t.Errorf("details なしが %v になった（want nil = NULL）", got)
	}
}

// 意味の行も欠けないこと。ログイン失敗の行の user_id は、送り手が書いた
// メールアドレスで、JSON の \u0000 で NUL が入る。
func TestSemanticAuditRowSurvivesInvalidBytes(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)

	action := "at-" + uuid.NewString()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM audit_logs WHERE action = $1`, action)
	})
	s := &AuditStore{pool: pool}
	if err := s.Insert(ctx, &AuditLog{UserID: "a\x00@example.com", Action: action, ResourceID: "r\xff"}); err != nil {
		t.Fatalf("監査の行を書けない: %v", err)
	}
	var user, resource string
	if err := pool.QueryRow(ctx, `SELECT user_id, resource_id FROM audit_logs WHERE action = $1`, action).
		Scan(&user, &resource); err != nil {
		t.Fatal(err)
	}
	if user != `a\x00@example.com` || resource != `r\xff` {
		t.Errorf("user_id=%q resource_id=%q", user, resource)
	}
}
