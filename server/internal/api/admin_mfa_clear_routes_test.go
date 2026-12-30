package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **管理者が他人の MFA を外す経路は、サーバに存在しませんでした。**
//
// 画面 (`app/admin/mfa-management/page.tsx`) には「リセット」「解除」の
// ボタンがあり、`POST /api/v1/users/:id/mfa/{reset,disable}` を呼びますが、
// 登録が無いので 404 になります。**MFA を紛失した利用者を、管理者が救済
// できない状態でした。**
//
// ★**綴りの似た `POST /api/v1/auth/mfa/disable` に繋いではいけません。**
// あちらは context の `user_id` を使う「自分の MFA を外す」実装です。
// 繋ぐと、管理者が「この利用者の MFA を解除しました」という画面を見ながら
// 自分の二要素を外します。**この取り違えを落とすのが、この検査の主目的です。**

var adminMFAHandlerNames = []string{
	"s.handlers.users.ResetMFA",
	"s.handlers.users.DisableMFA",
}

// ─── 経路が在り、admin に限られていること ────────────────────────────
func TestAdminMFAClearRoutesExistAndAreAdminOnly(t *testing.T) {
	g := scanRouterGroups(t, adminMFAHandlerNames)

	for _, h := range adminMFAHandlerNames {
		grp, found := g.registeredOn[h]
		if !found {
			t.Errorf("`%s` の登録が見つかりません。**画面のボタンは 404 に戻ります** "+
				"—— MFA を紛失した利用者を管理者が救済できません", h)
			continue
		}
		if !gatedBy(g, grp, "adminMiddleware") {
			t.Errorf("%s (%s) が adminMiddleware で守られていません。"+
				"**他人の二要素を外す操作です**", h, grp)
		}
	}
}

// ─── 対象が「パスの利用者」であること ────────────────────────────────
//
// **経路が在るだけでは足りません。** ハンドラが `c.Get("user_id")` を
// 対象に使っていたら、管理者は自分の MFA を外します —— 画面には
// 「この利用者を解除しました」と出ます。**症状が出るのは、外された本人が
// 次にログインしようとしたときだけです。**
func TestAdminMFAClearActsOnThePathUserNotTheCaller(t *testing.T) {
	const file = "handlers/users_handler.go"
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}

	body := func(name string) string {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name != name {
				continue
			}
			p, e := fset.Position(fn.Body.Pos()), fset.Position(fn.Body.End())
			b, err := os.ReadFile(p.Filename) // #nosec G304 -- fixed repo-local path
			if err != nil || e.Offset > len(b) {
				return ""
			}
			// 注記を落とした本体で照合する（srcscan。台帳 P4-22）。注記に同じ綴りが
			// 残っていても、その処理があることにはならない。
			return strings.Join(strings.Fields(srcscan.Code(b[p.Offset:e.Offset])), " ")
		}
		return ""
	}

	clear := body("clearUserMFA")
	if clear == "" {
		t.Fatal("clearUserMFA が見つかりません。走査が届いていません")
	}

	// 対象はパスから取ること。
	if !strings.Contains(clear, `c.Param("id")`) {
		t.Error(`対象を c.Param("id") から取っていません。` +
			`**管理者が自分の MFA を外す実装になっています**`)
	}
	// 呼び出し元の user_id は「誰が外したか」にしか使わないこと。
	// **監査に使うので `c.Get("user_id")` 自体は禁止できません。**
	// 禁止すべきは、それを解除の対象にすることです。
	if strings.Contains(clear, `targetID, _ := userID.(string)`) ||
		strings.Contains(clear, `h.Store.ClearMFAEnrollment(c.Request.Context(), userIDStr`) {
		t.Error("呼び出し元の user_id を解除の対象にしています")
	}

	// テナントで絞ること。
	if !strings.Contains(clear, `c.Get("tenant_id")`) || !strings.Contains(clear, "tenant_missing") {
		t.Error("テナントを名乗らない接続に解除を通しています。" +
			"**APIキー経由で他テナントの二要素を外せます**")
	}
	if !strings.Contains(clear, "ClearMFAEnrollment(c.Request.Context(), targetID, tenantID)") {
		t.Error("ClearMFAEnrollment にテナントを渡していません")
	}
	// 見つからないときに 200 を返さないこと。
	if !strings.Contains(clear, "StatusNotFound") {
		t.Error("対象が居ないときに 404 を返していません。" +
			"**押した管理者には成功に見えます**")
	}
	// 監査に残すこと。
	if !strings.Contains(clear, "h.auditAdminUserAction(c, action, targetID, reason)") {
		t.Error("監査行を書いていません。**誰がいつ他人の二要素を外したかが残りません**")
	}

	// 2 本が別の語彙で監査されること（reset と disable を後から区別できる）。
	if r, d := body("ResetMFA"), body("DisableMFA"); !strings.Contains(r, `"mfa_reset"`) ||
		!strings.Contains(d, `"mfa_disable"`) {
		t.Error("reset と disable が同じ action で記録されています。" +
			"どちらの操作だったかを後から問えません")
	}
}

// ─── 解除がバックアップコードも消すこと ──────────────────────────────
//
// **`DisableMFA` は `mfa_secret` と `mfa_enabled` しか落としません。**
// `VerifyBackupCode` は `mfa_enabled` を見ないので、解除したはずの利用者が
// **古い紙のコードで二要素を通せます。** 管理者が「解除しました」と
// 言える状態にするには、両方消す必要があります。
func TestClearMFAEnrollmentAlsoClearsBackupCodes(t *testing.T) {
	const file = "../store/users.go"
	// 注記を落として読む（srcscan。台帳 P4-22）。
	src, err := srcscan.ReadCode(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	i := strings.Index(src, "func (s *UserStore) ClearMFAEnrollment(")
	if i < 0 {
		t.Fatal("ClearMFAEnrollment が見つかりません")
	}
	fn := src[i:]
	if j := strings.Index(fn[1:], "\nfunc "); j >= 0 {
		fn = fn[:j+1]
	}
	flat := strings.Join(strings.Fields(fn), " ")

	if !strings.Contains(flat, "DELETE FROM mfa_backup_codes") {
		t.Error("バックアップコードを消していません。" +
			"**解除した利用者が、古い紙のコードで二要素を通せます**")
	}
	if !strings.Contains(flat, "tenant_id = $2::uuid") {
		t.Error("テナントで絞っていません。**他テナントの利用者の二要素を外せます**")
	}
	// **順序**: 先に users を更新し、成功してからコードを消すこと。
	// 逆だと、更新が失敗したときに「二要素は有効なのに復旧手段が無い」
	// 利用者ができます。
	u, d := strings.Index(flat, "UPDATE users"), strings.Index(flat, "DELETE FROM mfa_backup_codes")
	if u < 0 || d < 0 || u > d {
		t.Error("users の更新より先にバックアップコードを消しています。" +
			"**更新が失敗すると、二要素は有効なのに復旧手段だけが無い利用者ができます**")
	}
	if !strings.Contains(flat, "s.pool.Begin(ctx)") || !strings.Contains(flat, "tx.Commit(ctx)") {
		t.Error("2 つの書き込みが同じトランザクションに入っていません")
	}
	// 対象が居なければ何も消さないこと。
	if !strings.Contains(flat, "if ct.RowsAffected() == 0 {") {
		t.Error("更新行数を見ていません。**他テナントの利用者を指定しても" +
			"バックアップコードだけ消える**ことがあります")
	}
}
