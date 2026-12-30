package redact

// **ログと trace に出す前に、クエリの秘密が消えていること。**
//
// 実測 (2026-11-12、検証 EC2): api のアクセスログに有効な管理者 JWT が
// 平文で並んでいた。`docker logs kizashi-api` を読める人は、その JWT を
// そのまま使える（role=admin、exp まで有効）。
//
//	[GIN] … | 200 | 59.94s | … | GET "/ws/alerts?token=eyJhbGciOiJIUzI1NiI…"
//
// WebSocket はヘッダを付けられないので、トークンがクエリで来るのは避け
// られない。避けられるのは**それをそのままログへ書くこと**。

import (
	"strings"
	"testing"
)

// 本物と同じ形の JWT。**gitleaks の許す省略形に合わせること**
// （`^eyJ[A-Za-z0-9_-]{3,60}\.\.\.$`）。途中に `.` を入れると
// generic-api-key が entropy で拾い、CI の Gitleaks が赤になる（実測）。
const testJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."

func TestQueryHidesTheToken(t *testing.T) {
	got := Query("token=" + testJWT)
	if strings.Contains(got, "eyJ") {
		t.Fatalf("JWT がそのまま残っています: %s", got)
	}
	if !strings.Contains(got, Placeholder) {
		t.Fatalf("伏字が入っていません: %s", got)
	}
	if !strings.HasPrefix(got, "token=") {
		t.Errorf("名前が消えています（どの項目を伏せたか分からなくなる）: %s", got)
	}
}

func TestQueryKeepsHarmlessValues(t *testing.T) {
	got := Query("hours=168&status=open")
	for _, want := range []string{"hours=168", "status=open"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q が消えています: %s", want, got)
		}
	}
	if strings.Contains(got, Placeholder) {
		t.Errorf("伏せる必要のない値を伏せています: %s", got)
	}
}

func TestQueryHidesEveryKnownName(t *testing.T) {
	for _, k := range []string{
		"token", "access_token", "refresh_token", "id_token",
		"api_key", "apikey", "key", "secret",
		"password", "passwd", "pwd", "code", "signature", "sig",
	} {
		got := Query(k + "=s3cret-value")
		if strings.Contains(got, "s3cret-value") {
			t.Errorf("%s の値が残っています: %s", k, got)
		}
	}
}

func TestQueryIgnoresCaseOfTheName(t *testing.T) {
	for _, raw := range []string{"TOKEN=abc", "Token=abc", "ApiKey=abc"} {
		if got := Query(raw); strings.Contains(got, "abc") {
			t.Errorf("%q の値が残っています: %s", raw, got)
		}
	}
}

// ★**読めないクエリは丸ごと伏せる。** 「伏せる名前が見つからなかった」と
// して素通しすると、そこに入っているトークンが出る。
func TestQueryHidesEverythingWhenItCannotBeParsed(t *testing.T) {
	// `%zz` は不正なパーセント符号化なので ParseQuery が失敗する
	got := Query("token=" + testJWT + "&broken=%zz")
	if strings.Contains(got, "eyJ") {
		t.Fatalf("解析に失敗したのに中身が出ています: %s", got)
	}
	if got != Placeholder {
		t.Errorf("丸ごと伏せていません: %s", got)
	}
}

func TestPathWithQueryKeepsThePath(t *testing.T) {
	got := PathWithQuery("/ws/alerts?token=" + testJWT)
	if !strings.HasPrefix(got, "/ws/alerts?") {
		t.Fatalf("パスが壊れています: %s", got)
	}
	if strings.Contains(got, "eyJ") {
		t.Fatalf("JWT が残っています: %s", got)
	}
}

func TestPathWithQueryLeavesAPlainPathAlone(t *testing.T) {
	const p = "/api/v1/alerts/stats"
	if got := PathWithQuery(p); got != p {
		t.Errorf("クエリの無いパスを変えています: %q → %q", p, got)
	}
}

func TestURLHidesTokenInAbsoluteAndRelativeForms(t *testing.T) {
	for _, raw := range []string{
		"https://example.test/ws/alerts?token=" + testJWT,
		"/ws/cloud?token=" + testJWT + "&hours=24",
	} {
		got := URL(raw)
		if strings.Contains(got, "eyJ") {
			t.Errorf("JWT が残っています: %s → %s", raw, got)
		}
	}
}

func TestURLLeavesAQuerylessURLAlone(t *testing.T) {
	const u = "https://example.test/health"
	if got := URL(u); got != u {
		t.Errorf("クエリの無い URL を変えています: %q → %q", u, got)
	}
}

// 空の値は伏せない（`?token=` だけなら秘密は入っていない）。
// 伏字にすると「値があった」と誤読させる。
func TestQueryLeavesAnEmptyValueEmpty(t *testing.T) {
	if got := Query("token="); got != "token=" {
		t.Errorf("空の値を伏せています: %s", got)
	}
}
