#!/usr/bin/env python3
"""期限と回数の付いた登録トークン（migration 521）が、効いていることを確かめる。

対象:
  server/internal/store/enrollment_tokens_test.go
  server/internal/ingestion/enroll_agent_id_test.go（TestEnroll_PassesTheCSRKeyToTheTokenCheck）
  server/internal/api/handlers/enrollment_tokens_handler_test.go
  server/internal/ingestion/enroll_agent_id_test.go（TestEnroll_TokenRaceLoser… / TestEnroll_ClaimIsKept…）

2026-10-07 まで、端末の登録が受け付けるのは settings.enrollment_token の
1 本だけだった。期限も回数の上限も無く全テナント共通で、取り込み口は
インターネットに開いている。それを知る者は何台でも端末を登録して、CA の
署名した証明書を受け取れた。

DB が要ります。`TEST_DATABASE_URL` が無いと store の検査は skip し、
変異は生き残って見えます —— それは「効かない」ではなく「確かめていない」です。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

ST = 'server/internal/store/enrollment_tokens.go'
AG = 'server/internal/store/agents.go'
IN = 'server/internal/ingestion/handler.go'
HS = 'server/internal/api/handlers/settings_handler.go'
HE = 'server/internal/api/handlers/enrollment_tokens_handler.go'
IH = 'server/internal/api/handlers/installer_handler.go'

CASES = [
    (ST, '\tcase r.revoked:\n\t\treturn ErrEnrollmentTokenRevoked\n',
         '',
     '失効を見ない（失効したトークンで登録できる）'),
    (ST, '\tcase !now.Before(r.expiresAt):\n\t\treturn ErrEnrollmentTokenExpired\n',
         '',
     '期限を見ない（期限切れのトークンで登録できる）'),
    (ST, '\tcase r.useCount >= r.maxUses:\n\t\treturn ErrEnrollmentTokenExhausted\n',
         '',
     '回数を見ない（1 回限りのトークンで何台でも登録できる）'),
    (ST, '\tswitch {\n\tcase r.revoked:',
         '\tswitch {\n\tcase r.usedByKey:\n\t\treturn nil\n\tcase r.revoked:',
     '同じ鍵の再試行を失効より先に通す（失効が使用済みの端末に効かない）'),
    (ST, 'SET use_count = use_count + 1, last_used_at',
         'SET last_used_at',
     '使用を数えない'),
    # 置いていない変異: consumeEnrollmentToken の `FOR UPDATE` を外す。
    # TestEnrollmentToken_LastUseRaceHasOneWinner は試行が実際に重なったときしか
    # 赤くならず、実測（2026-10-07）でも当たり外れがあった。重ならない回は
    # 「1 つ通って残りは使い切り」で正しく見えるので、1 箇所壊すハーネスでは
    # 決まった結果を出せない。上限そのものは表の CHECK (use_count <= max_uses)
    # がロック無しでも守る（その場合、負けた側は使い切りではなく DB の失敗になる）。
    (ST, '\tif r.usedByKey {\n\t\t// 同じ鍵の再試行。1 回目の記録が既にあり、端末も同じ。\n\t\treturn recorded, nil\n\t}\n',
         '',
     '同じ鍵の再試行を別の使用として数える（1 回限りの端末が自分の再試行で締め出される）'),
    (ST, '\t\treturn recorded, nil\n',
         '\t\treturn agentID, nil\n',
     '同じ鍵の再試行に、名乗った新しい ID で証明書を出す（使い切ったトークンで端末が何台でも増える）'),
    (ST, '\tcase err == nil:\n\t\tr.usedByKey = true\n\tcase errors.Is(err, pgx.ErrNoRows):\n\t\tr.usedByKey = false\n',
         '\tcase err == nil:\n\tcase errors.Is(err, pgx.ErrNoRows):\n',
     '使用の記録をロックの前の snapshot で読む（1 回目と同時の再試行が「使い切り」で断られる）'),
    (ST, 'func insertAudit(ctx context.Context, tx pgx.Tx, actor AuditActor, action, resourceID string, details map[string]interface{}) error {\n',
         'func insertAudit(ctx context.Context, tx pgx.Tx, actor AuditActor, action, resourceID string, details map[string]interface{}) error {\n\tif action == "enrollment_token_use" {\n\t\treturn nil\n\t}\n',
     '使用を監査ログに残さない'),
    (ST, 'func insertAudit(ctx context.Context, tx pgx.Tx, actor AuditActor, action, resourceID string, details map[string]interface{}) error {\n',
         'func insertAudit(ctx context.Context, tx pgx.Tx, actor AuditActor, action, resourceID string, details map[string]interface{}) error {\n\tif action == "enrollment_token_issue" {\n\t\treturn nil\n\t}\n',
     '発行を監査ログに残さない'),
    (ST, 'func insertAudit(ctx context.Context, tx pgx.Tx, actor AuditActor, action, resourceID string, details map[string]interface{}) error {\n',
         'func insertAudit(ctx context.Context, tx pgx.Tx, actor AuditActor, action, resourceID string, details map[string]interface{}) error {\n\tif action == "enrollment_token_revoke" {\n\t\treturn nil\n\t}\n',
     '失効を監査ログに残さない'),
    (ST, '\treturn r.refusal(time.Now())\n}',
         '\tif e := r.refusal(time.Now()); e != nil {\n\t\treturn e\n\t}\n\t_, _ = s.pool.Exec(ctx, `UPDATE agent_enrollment_tokens SET use_count = use_count + 1 WHERE id = $1::uuid`, r.id)\n\treturn nil\n}',
     '事前照合（ingestion）でも数える（1 回の登録で 2 回減る）'),
    (AG, '\t\t\tusedAs, err := s.consumeEnrollmentToken(ctx, enrollToken, hex.EncodeToString(sum[:]), agentID)\n\t\t\tif err != nil {\n\t\t\t\treturn "", "", "", err\n\t\t\t}',
         '\t\t\tusedAs, err := agentID, error(nil)\n\t\t\t_, _ = s.consumeEnrollmentToken, sum\n\t\t\tif err != nil {\n\t\t\t\treturn "", "", "", err\n\t\t\t}',
     '署名で数えない'),
    (AG, '\t\tif err := s.verifyLegacyEnrollmentToken(ctx, enrollToken); err != nil {\n\t\t\treturn "", "", "", err\n\t\t}',
         '\t\t_ = s.verifyLegacyEnrollmentToken',
     '署名の口で共通トークンを確かめない（届く者が誰でも署名させられる）'),
    (AG, '\tif until != nil && !time.Now().Before(*until) {',
         '\tif false && until != nil && !time.Now().Before(*until) {',
     '共通トークンの期限を見ない（止めたはずの共通トークンが通る）'),
    (AG, '\tif errors.Is(err, errLegacyDeadlineUnreadable) {\n\t\treturn ErrLegacyEnrollmentDisabled\n\t}',
         '\tif errors.Is(err, errLegacyDeadlineUnreadable) {\n\t\treturn nil\n\t}',
     '読めない期限を「期限なし」と読む（誤記で開く）'),
    (ST, '\tif errors.Is(err, errLegacyDeadlineUnreadable) {\n\t\t// 照合と同じく「停止」と読む。画面には期限なしで止まっていると出る。\n\t\tst.Accepted = false',
         '\tif errors.Is(err, errLegacyDeadlineUnreadable) {\n\t\t// 照合と同じく「停止」と読む。画面には期限なしで止まっていると出る。\n\t\tst.Accepted = st.Configured',
     '読めない期限を、画面では「受け付けている」と出す（照合と画面が食い違う）'),
    (AG, '\tif renewal {\n\t\trenewalToken',
         '\tif renewal && s.VerifyEnrollmentToken(ctx, "x", "") == nil {\n\t\trenewalToken',
     '更新が登録トークンに左右される（共通トークンを止めると既存の端末が更新できない）'),
    (IN, '\t\t\tif verifyKey, err = csrPublicKeySHA256(req.GetCsr()); err != nil {',
         '\t\t\tif _, err = csrPublicKeySHA256(req.GetCsr()); err != nil {',
     '事前照合に鍵を渡さない（使い切った 1 回限りのトークンで再試行が断られる）'),
    (IN, '\t\tif strings.HasPrefix(token, store.EnrollmentTokenPrefix) {\n\t\t\tif verifyKey',
         '\t\tif true {\n\t\t\tif verifyKey',
     '共通トークンでも CSR を先に読む（トークンを持たない相手に公開鍵の検証をさせる）'),
    (HS, '\t\tif managedSettingKeys[key] {\n\t\t\tcontinue\n\t\t}\n',
         '',
     '設定の一括保存が登録トークンと期限を書き戻す（監査を経ずに変わる）'),
    (HE, '\tc.Header("Cache-Control", "no-store")\n',
         '',
     '平文のトークンを返す応答をキャッシュさせる'),
    (HS, '\tif h.Enrollment != nil {\n\t\terr = h.Enrollment.RotateLegacyEnrollmentToken',
         '\tif false {\n\t\terr = h.Enrollment.RotateLegacyEnrollmentToken',
     '共通トークンの作り直しを監査ログに残さない'),
    (IH, 'regexp.MustCompile(`^[A-Za-z0-9._~-]{0,256}$`)',
         'regexp.MustCompile(`^[A-Za-z0-9.~-]{0,256}$`)',
     'インストーラが発行したトークンの文字（_）を拒む（新しいトークンのコマンドがすべて 400）'),
    (HE, '\tif req.TTLHours > int(store.MaxEnrollmentTokenTTL/time.Hour) {',
         '\tif false {',
     '有効期間の上限を掛け算の後で見る（int64 が一周して短い期限のトークンが出る）'),
    (HE, '\tif set != 1 {',
         '\tif set > 1 {',
     '空の本文で共通トークンの期限を外す（止めた共通トークンが黙って生き返る）'),
    (IN, '\t\tif !renewal && claimed && claimNew && errors.Is(err, store.ErrInvalidEnrollmentToken) {',
         '\t\tif claimNew && false {',
     '署名口に断られた登録の ID の印を残す（証明書の出ていない ID が発行済みに見える）'),
    (IN, '\t\tif !renewal && claimed && claimNew && errors.Is(',
         '\t\tif !renewal && claimed && (claimNew || true) && errors.Is(',
     '前から同じ鍵で発行済みの ID の印まで外す（再試行の失敗で正規の端末の記録が消える）'),
    (IN, 'claimNew && errors.Is(err, store.ErrInvalidEnrollmentToken) {',
         'claimNew {',
     '署名口の一時的な失敗でも印を外す（トークンは断られていない）'),
    (IN, '\t\t\trowWasNew = !found\n',
         '\t\t\trowWasNew = true\n',
     'ハートビートで先にできていた行も、作ったものとして扱う'),
    (AG, '\t\t\t  AND cert_not_after IS NULL AND last_seen IS NULL`,',
         '\t\t\t  AND cert_not_after IS NULL`,',
     '印を外すとき、使われ始めた行（ハートビートが来た）まで消す'),
    (AG, '\t\tWHERE id = $1::uuid AND cert_pubkey_sha256 = $2 AND cert_not_after IS NULL`,',
         '\t\tWHERE id = $1::uuid AND cert_not_after IS NULL`,',
     '印を外すとき鍵を見ない（別の鍵が押さえた印まで外す）'),
    (AG, '\t\tWHERE id = $1::uuid AND cert_pubkey_sha256 = $2 AND cert_not_after IS NULL`,',
         '\t\tWHERE id = $1::uuid AND cert_pubkey_sha256 = $2`,',
     '証明書の出た行の印まで外す'),
]

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    # -run から検査を落とすと、それが見ている変異が生き残ります。
    cmd=['go', 'test', '-count=1', '-run',
         'TestEnrollmentToken_|TestLegacyEnrollmentToken_|TestEnroll_PassesTheCSRKeyToTheTokenCheck'
         '|TestIssueEnrollmentToken_|TestRevokeEnrollmentToken_|TestSetLegacyEnrollmentDeadline'
         '|TestSettingsUpdate_SkipsManagedEnrollmentKeys|TestRegenerateToken_GoesThroughTheAuditedStore'
         '|TestInstallerAcceptsIssuedEnrollmentTokens|TestEnroll_LegacyTokenIsCheckedBeforeTheCSRIsParsed'
         '|TestEnroll_TokenRaceLoserReleasesItsClaim|TestEnroll_ClaimIsKeptUnlessThisRequestMadeItAndTheTokenWasRefused'
         '|TestReleaseAgentCertClaim',
         './internal/store/', './internal/ingestion/', './internal/api/handlers/'],
    cwd='server',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
