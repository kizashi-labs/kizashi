package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/store/dbtest"
)

// 控えに残してはいけない値。どの材料もこれを含む。
const auditCanary = "S3cretCanary"

type auditMaterial struct {
	name, path, contentType string
	body                    []byte
}

// auditMaterials は、以前の控えが秘密を残した、または PostgreSQL に断られた形。
func auditMaterials(t *testing.T) []auditMaterial {
	t.Helper()
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	fw, err := mw.CreateFormFile("file", "rules.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("title: " + auditCanary))
	_ = mw.Close()

	jp := []byte("title: " + auditCanary + "\n# " + strings.Repeat("検知", 200))
	if utf8.Valid(jp[:500]) {
		jp = append([]byte("x"), jp...)
	}
	if utf8.Valid(jp[:500]) {
		t.Fatal("材料の 500 バイト目が文字の途中に来ていない。切れ目の検査になっていない")
	}
	const imp = "/api/v1/rules/import/sigma"
	const scep = "/api/v1/admin/mdm/integrations/scep/credentials"
	pad := strings.Repeat("z", 5000)
	return []auditMaterial{
		{"PEM の秘密鍵", scep, "application/x-pem-file",
			[]byte("-----BEGIN PRIVATE KEY-----\n" + auditCanary + "\n-----END PRIVATE KEY-----\n")},
		{"SCEP の共有秘密だけ", scep, "", []byte(auditCanary)},
		{"url: の行", imp, "text/yaml", []byte("url: https://hooks.example/" + auditCanary)},
		{"フォーム", imp, "application/x-www-form-urlencoded", []byte("id=" + auditCanary)},
		{"日本語の YAML", imp, "application/yaml", jp},
		{"日本語の YAML（控えより長い）", imp, "application/yaml", append(jp, strings.Repeat("検", 3000)...)},
		{"NUL を含むバイナリ", scep, "application/octet-stream", []byte("0\x82\x00\xff" + auditCanary + "\x00\xfe")},
		{"multipart", imp, mw.FormDataContentType(), form.Bytes()},
		{"JSON の文字列", scep, "application/json", []byte(`"` + auditCanary + `"`)},
		{"JSON の文字列（控えより長い）", scep, "application/json", []byte(`"` + auditCanary + pad + `"`)},
		{"JSON の配列の中の文字列", scep, "application/json", []byte(`["` + auditCanary + `",["` + auditCanary + `"]]`)},
		{"波括弧で始まるが JSON でない", scep, "text/plain", []byte(`{` + auditCanary + `}`)},
		{"項目名に見える部分のある非 JSON", scep, "text/plain", []byte(`{"` + auditCanary + `" = 1}`)},
		{"同じ（控えより長い）", scep, "text/plain", []byte(`{"` + auditCanary + `" = 1}` + pad)},
		{"JSON のあとに別の値が続く", scep, "text/plain", []byte(`{"` + auditCanary + `":1} ` + pad)},
		{"角括弧で始まる設定（控えより長い）", scep, "text/plain", []byte("[" + auditCanary + "]\n" + pad)},
		{"JSON の値に NUL", imp, "application/json", []byte(`{"name":"a\u0000b","password":"` + auditCanary + `"}`)},
		{"JSON の値に不正な UTF-8", imp, "application/json", []byte("{\"name\":\"\xff\xe6\xa4\",\"password\":\"" + auditCanary + `"}`)},
		{"長い日本語の項目名", imp, "application/json",
			[]byte(`{"` + strings.Repeat("項目", 100) + `":1,"x` + strings.Repeat("項目", 100) + `":2,"token":"` + auditCanary + `"}`)},
		{"Content-Type に秘密", scep, "text/" + auditCanary, []byte(auditCanary)},
		{"Content-Type が長くて壊れている", scep, "text/plain\x00\xff" + strings.Repeat("a", 2000), []byte(auditCanary)},
		{"Content-Type の引数に秘密", scep, "text/plain; x=" + auditCanary, []byte(auditCanary)},
	}
}

func (m auditMaterial) run(t *testing.T) AuditEntry {
	t.Helper()
	res := runPassthrough(t, m.path, bytes.NewReader(m.body), routerBodyLimit, func(r *http.Request) {
		if m.contentType != "" {
			r.Header.Set("Content-Type", m.contentType)
		}
	})
	if res.body != string(m.body) {
		t.Errorf("ハンドラに全文が届いていない（%d / %d バイト）", len(res.body), len(m.body))
	}
	return res.entry
}

func TestAuditBody_NothingUnnamedIsStored(t *testing.T) {
	for _, m := range auditMaterials(t) {
		t.Run(m.name, func(t *testing.T) {
			got := m.run(t).RequestBody
			if strings.Contains(got, auditCanary) {
				t.Errorf("中身が監査ログに残る: %.200q", got)
			}
			if !utf8.ValidString(got) || strings.Contains(got, "\x00") {
				t.Errorf("PostgreSQL が断る控え（不正な UTF-8 か NUL）: %.200q", got)
			}
			if !json.Valid([]byte(got)) || len(got) > auditBodyLimit {
				t.Errorf("JSON でないか上限超過（%d バイト）: %.200q", len(got), got)
			}
		})
	}
}

// 種類と長さは残ること。長さは、控えに読んだ分を全長と偽らないこと。
func TestAuditBody_OmittedBodySaysTypeAndLength(t *testing.T) {
	long := strings.Repeat("あ", 3000) // 9,000 バイト
	for _, tc := range []struct {
		name, contentType, body string
		declared                int64
		want                    string
	}{
		{"全部読めた", "text/yaml; charset=utf-8", "abc", 3, `{"_omitted":true,"_type":"text/yaml","_bytes":3}`},
		{"控えの上限ちょうど", "", long[:3000] + long[:1096], -1, `{"_omitted":true,"_type":"none","_bytes":4096}`},
		{"続きがあり、申告がある", "TEXT/Plain", long, 9000, `{"_omitted":true,"_type":"text/plain","_declared_bytes":9000}`},
		{"続きがあり、申告が無い", "x/y", long, -1, `{"_omitted":true,"_type":"other","_bytes_at_least":4096}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runPassthrough(t, "/api/v1/x", strings.NewReader(tc.body), routerBodyLimit, func(r *http.Request) {
				r.Header.Set("Content-Type", tc.contentType)
				r.ContentLength = tc.declared
			})
			if res.entry.RequestBody != tc.want {
				t.Errorf("got  %s\nwant %s", res.entry.RequestBody, tc.want)
			}
		})
	}
}

// 項目名の下にある値は、これまでどおり読めること（伏せすぎない）。
func TestAuditBody_NamedValuesStayReadable(t *testing.T) {
	body := `{"ids":["a-1","a-2"],"n":3,"nested":[{"state":"open"}]}`
	if got := redactAuditBody("/api/v1/x", wholeBody([]byte(body))); got != body {
		t.Errorf("got %s want %s", got, body)
	}
	if got, want := redactAuditBody("/api/v1/x", wholeBody([]byte(`["s",7,true,null,{"state":"open"}]`))),
		`["__unnamed__","__unnamed__",true,null,{"state":"open"}]`; got != want {
		t.Errorf("got %s want %s", got, want)
	}
}

// どの材料でも、実際の PostgreSQL に監査の行が 1 件入ること。
func TestAuditBody_EveryRowIsAcceptedByPostgres(t *testing.T) {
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

	a := &AuditLogger{pool: pool}
	for _, m := range auditMaterials(t) {
		t.Run(m.name, func(t *testing.T) {
			e := m.run(t)
			e.Path = "/ab-" + uuid.NewString()
			t.Cleanup(func() {
				_, _ = pool.Exec(context.Background(), `DELETE FROM audit_logs WHERE path = $1`, e.Path)
			})
			a.log(ctx, e)
			var rows int
			var stored string
			if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(min(request_body), '') FROM audit_logs WHERE path = $1`,
				e.Path).Scan(&rows, &stored); err != nil {
				t.Fatal(err)
			}
			if rows != 1 || stored != e.RequestBody {
				t.Errorf("監査の行が %d 件（want 1）。控え: %.200q", rows, e.RequestBody)
			}
		})
	}
}
