package auth

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/srcscan"
)

// ログアウトの失効が、再起動で取り消されない形になっていること。
//
// ── 何が起きていたか ────────────────────────────────────────────────
//
// TokenBlocklist はメモリの map だけだった。設計コメントにも "in memory" と
// 書いてあり、事故ではなく意図された作りだった。**だが帰結が書かれて
// いなかった。**
//
//	トークンの有効期間は 24 時間。失効はプロセス内にしか無い。
//	**API を再起動すると、ログアウト済みのトークンが再び有効になる。**
//
// デプロイや `docker compose up -d` のたびに、それまでの全ログアウトが
// 取り消される。共有端末でログアウトした、漏洩を疑って失効させた、という
// 場面で効かない。
//
// `user_sessions` 表 (migration 031) は最初からあり、`jti` 列には
// **「blocklist連携」というコメントまで書いてあった。** 読み書きだけが
// 無かった。

func blocklistSource(t *testing.T) string {
	t.Helper()
	// 注記を落として読む（srcscan。台帳 P4-22）。下の blocklistFunc も `//` を
	// 落とすが、行頭が `*` の注記行（ブロック注記の中身）はそちらでは落ちない。
	code, err := srcscan.ReadCode("blocklist.go")
	if err != nil {
		// **skip にしない。** 読めないなら確かめていない。
		t.Fatalf("blocklist.go を読めません: %v", err)
	}
	return code
}

func blocklistFunc(t *testing.T, src, name string) string {
	t.Helper()
	var code strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		code.WriteString(line)
		code.WriteString("\n")
	}
	c := code.String()
	head := "func (b *TokenBlocklist) " + name + "("
	i := strings.Index(c, head)
	if i < 0 {
		t.Fatalf("TokenBlocklist.%s が見つかりません", name)
	}
	rest := c[i:]
	if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// 失効が表に残ること。
//
// ★**書き先を user_sessions から revoked_tokens に移した（migration 523）。**
// user_sessions は `users(id)` への外部キーを持つので、`users` に行の無い
// env の管理者（UserID = "admin"）の失効は構造上書けず、**その管理者の
// ログアウトは一度も保存されていなかった。** さらに login 行の無いトークンでは
// 新しい行を INSERT していて、それがログイン履歴として数えられ識別リスクを
// 膨らませていた。
func TestRevocationReachesTheTable(t *testing.T) {
	src := blocklistSource(t)

	body := blocklistFunc(t, src, "Revoke")
	if !strings.Contains(body, "INSERT INTO revoked_tokens") {
		t.Error("Revoke が revoked_tokens へ書いていません。" +
			"**メモリだけに戻すと、再起動でログアウトが取り消されます**")
	}
	// **user_sessions には行を作らないこと。** 作ると、ログアウトのたびに
	// 「認証が通ったログイン」が 1 件増える（identity_risk_store が数える）。
	if strings.Contains(body, "INSERT INTO user_sessions") {
		t.Error("Revoke が user_sessions に行を作っています。" +
			"ログアウトがログイン履歴として数えられ、識別リスクが膨らみます")
	}
	// 利用者 ID で縛らないこと。縛ると env の管理者の失効が書けない。
	if strings.Contains(body, "::uuid") {
		t.Error("Revoke が利用者 ID を uuid に変換しています。" +
			"env の管理者（UserID = \"admin\"）の失効が必ず失敗します")
	}

	load := blocklistFunc(t, src, "LoadRevoked")
	for _, from := range []string{"FROM revoked_tokens", "FROM user_sessions"} {
		if !strings.Contains(load, from) {
			t.Errorf("LoadRevoked が %s を読んでいません。"+
				"**その経路で書かれた失効が、どの replica にも届きません**", from)
		}
	}
	if !strings.Contains(load, "revoked = TRUE") {
		t.Error("LoadRevoked が user_sessions を revoked で絞っていません")
	}
	if strings.Count(load, "expires_at > NOW()") < 2 {
		t.Error("LoadRevoked が期限切れを除いていません。無制限に積み上がります")
	}
}

// 失効できなかったことが呼び出し側に届く形であること。
//
// **戻り値が無いと、呼び出し側は必ず成功として 200 を返す。**
// 失効できなかったことが誰にも届かない —— これが元の壊れ方だった。
func TestRevokeReportsFailure(t *testing.T) {
	src := blocklistSource(t)
	want := regexp.MustCompile(
		`func \(b \*TokenBlocklist\) Revoke\(ctx context\.Context, jti string, expiry time\.Time\) error`)
	if !want.MatchString(src) {
		t.Error("TokenBlocklist.Revoke が error を返していません。" +
			"保存できなかったことを呼び出し側へ返すこと")
	}
	load := regexp.MustCompile(
		`func \(b \*TokenBlocklist\) LoadRevoked\(ctx context\.Context\) \(int, error\)`)
	if !load.MatchString(src) {
		t.Error("TokenBlocklist.LoadRevoked が (int, error) を返していません")
	}
}

// 1 件でも読めなければ全体を失敗にすること。
//
// **continue で飛ばすと、失効が 1 本だけ黙って消えてそのトークンが通る。**
// 残りは読めているので件数は正常に見え、区別がつかない。
func TestLoadRevokedDoesNotSkipRows(t *testing.T) {
	src := blocklistSource(t)
	body := blocklistFunc(t, src, "LoadRevoked")
	if strings.Contains(body, "continue") {
		t.Error("LoadRevoked が読めない行を continue で飛ばしています。" +
			"**失効が 1 本消えると、そのトークンが通ります**")
	}
	if !strings.Contains(body, "rows.Err()") {
		t.Error("LoadRevoked が rows.Err() を見ていません")
	}
}

// 保存先が無くても、動いている間は失効が効くこと。
//
// **ここは ZeroTrust のポリシーと逆の判断。** あちらは「片方だけ効くと
// 分かりにくい」ので両方やめた。失効は**「効きすぎる」方が安全側**なので、
// 書けなかった分もメモリには入れる。ただし error は返す。
func TestRevokeStillAppliesInMemoryWithoutAStore(t *testing.T) {
	b := NewTokenBlocklist(nil)
	jti := "test-jti"
	exp := time.Now().Add(time.Hour)

	err := b.Revoke(context.Background(), jti, exp)
	if err == nil {
		t.Error("保存先が無いのに成功を返しました。**押した人に届きません**")
	}
	if !b.IsRevoked(jti) {
		t.Error("保存先が無いときに、メモリ上でも失効していません。" +
			"**動いている間だけでも効かせること** —— 失効は効きすぎる方が安全側です")
	}
}
