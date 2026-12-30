-- ユーザー定義アラートルール（custom_alert_rules）をテナントごとにする
--
-- 072 で作られたまま tenant_id も方針も無く、027 のマルチテナント化からも
-- 450/451 の RLS からも漏れていた（072 より後にこの表を作り直す・変える
-- migration は無い。2026-12-19 に migrations を全部たどって確かめた）。
-- 読み書きは全部 `WHERE id = $1` だけで:
--
--	テナント A の利用者が作ったルールが、**全テナントの端末のイベント**で発火する
--	（評価器は有効なルールを全部読み、どの端末のイベントにも当てていた）
--	A の利用者が B のルールを一覧・取得・変更・削除・有効切替できる
--
-- 技術見直し（2026-12-18）の B10。手本は 608（ai_triage_rules）と 606。
-- 順番も同じ: 列を足す → 既存行を既定テナントへ → DEFAULT → NOT NULL → 方針。
--
-- ## 既存行の寄せ方
--
-- 既定テナントへ寄せる（604 / 606 / 608 と同じ）。顧客ごとに 1 台で動かす
-- 今の形では、既存のルールは既定テナントのもの。
--
-- created_by（作った利用者）から持ち主を引く案は採らない。この列は
-- **要求の本文からそのまま入る**（作成の入力 `CreatedBy` を認証から埋めて
-- いない）ので、持ち主の証拠にならない。他社の利用者の ID を書いて作った
-- ルールを、この migration で他社へ移すことになる。
ALTER TABLE custom_alert_rules ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE custom_alert_rules
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

-- 328 と同じ式。ハンドラは明示的にも tenant_id を入れる（DEFAULT だけに
-- 頼ると、テナントを持たない ctx から書いたときに既定テナントへ黙って入るため）。
ALTER TABLE custom_alert_rules
    ALTER COLUMN tenant_id SET DEFAULT COALESCE(
        NULLIF(current_setting('app.tenant_id', true), '')::uuid,
        '00000000-0000-0000-0000-000000000001'
    );
ALTER TABLE custom_alert_rules ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_custom_alert_rules_tenant ON custom_alert_rules(tenant_id, created_at);

-- WITH CHECK は書かない（USING がそのまま WITH CHECK に使われる。463 / 604 / 606 / 608 と同じ）。
-- 抜け道は 450 の名乗り（= 'system'）だけ。評価器の読み込みは名乗って全テナントを読み、
-- 端末のテナントで当てるルールを選ぶ（internal/detection/custom_rules.go）。
ALTER TABLE custom_alert_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE custom_alert_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS custom_alert_rules_tenant_isolation ON custom_alert_rules;
CREATE POLICY custom_alert_rules_tenant_isolation ON custom_alert_rules
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
