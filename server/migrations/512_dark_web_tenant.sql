-- Migration 512: ダークウェブ監視（dark_web_findings / dark_web_keywords）にテナントを持たせる（台帳 P1-4 残 6）
--
-- どちらの表にもテナント列が無かった。/dark-web はログインしていれば誰でも、
-- 全テナントの検出（漏れた資格情報・ブランドの言及・なりすましドメイン）を読み、
-- 状態を書き換え、他社の検出から自分のアラートを作れた。監視キーワード
-- （ドメイン・役員の氏名・ブランド名）も全テナント分が見え、admin は他社の
-- キーワードを書き換え・削除できた。キーワードは表全体で UNIQUE だったので、
-- 別の会社が同じ語（例えば共通の取引先名）を登録すると「既にある」で断られ、
-- その断られ方から他社が何を監視しているかが分かった。
--
-- 作成者が残っていないので、既存の行は既定テナントへ寄せる。キーワードの一意性は
-- テナントの中に限る。

ALTER TABLE dark_web_findings ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE dark_web_keywords ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE dark_web_findings SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE dark_web_keywords SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

ALTER TABLE dark_web_keywords DROP CONSTRAINT IF EXISTS dark_web_keywords_keyword_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_dark_web_keywords_tenant_keyword
    ON dark_web_keywords (tenant_id, keyword);

CREATE INDEX IF NOT EXISTS idx_dark_web_findings_tenant ON dark_web_findings (tenant_id, discovered_at DESC);
