-- 568: rules に RLS を張る（段階 2 の残り。docs/design/テナントごとの検知ルールとIOC設計.md）。
--
-- 段階 2 でテナントの管理者が自テナントの検知ルールを書けるようになった（#2107）。
-- ルールの内容（何を、どの条件で追っているか）はそのテナントの調査の手の内なので、
-- ほかのテナントに読ませない。これまでは読む口ごとに SQL で絞っていたが、口が増える
-- たびに漏れる（#2107 のレビューで、別系統の /rules/test から名前が引けたのが実例）。
--
-- 方針は ioc_entries（564）と同じ「共有 ∪ 自テナント」:
--   tenant_id IS NULL            共有のルール（運用者・パック・SigmaHQ）。誰からも見える
--   tenant_id = app.tenant_id    自テナントのルール
--   app.tenant_id = 'system'     名乗り（検知エンジン・背景の仕事）は全部
-- テナント未設定の接続は共有だけが見える —— 抜け道ではない（テナントの行は 0 行）。
-- 書き込みも同じ式で縛る（テナント X は X の行か共有の行にしか触れない）。共有の行を
-- 書けるのが運用者だけであることは API が決める（RuleHandler.getWritable）。
--
-- 読み手の名乗り: detection（cmd/detection の本体の ctx）・遡り探索・ルールパックの
-- 読み込み（cmd/api の本体の ctx）は WithSystemAccess の下で読む。api の Sigma の読み込み
-- （sigma_db.go）は context.Background() から読んでいたので、この版で名乗りを足した。
ALTER TABLE rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE rules FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rules_tenant_isolation ON rules;
CREATE POLICY rules_tenant_isolation ON rules
    USING (tenant_id IS NULL
           OR tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
