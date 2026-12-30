-- 474_vendor_assessment_fields.sql
--
-- ベンダー評価の画面 (app/admin/vendor-assessment) が持っている項目を、
-- 実際に保存できるようにする。
--
-- 背景: `vendor_assessments` は migration 098 で作られていて、
-- `scores JSONB` / `overall_score` / `findings` / `status` を持っている。
-- 画面はそれに加えて「どの製品の、どの版を、何の用途で評価し、誰が何を
-- 条件に承認したか」を扱うが、**その置き場が無かった。**
--
-- 画面の「新規評価案件を作成」はサーバに何も送らず、React の状態にだけ
-- 足していた —— 作った案件は再読込で消える。
--
-- 足す列は画面が実際に入力・表示するものだけに絞る。会社の素性
-- (設立年・本社・売上規模・上場・認証) は**評価ではなくベンダーの属性**
-- なので `third_party_vendors` 側に置く。

ALTER TABLE vendor_assessments
    ADD COLUMN IF NOT EXISTS product_name     TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS product_version  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS use_case         TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS risk_rating      TEXT NOT NULL DEFAULT 'low',
    ADD COLUMN IF NOT EXISTS recommendation   TEXT,
    ADD COLUMN IF NOT EXISTS conditions       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS final_approver   TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS approval_date    DATE,
    ADD COLUMN IF NOT EXISTS identified_risks JSONB NOT NULL DEFAULT '[]',
    ADD COLUMN IF NOT EXISTS template_id      UUID,
    ADD COLUMN IF NOT EXISTS created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- 画面の select と同じ語彙に閉じる。**画面の select を唯一の門にしない** ——
-- API を直に叩いた行が、色も名前も付かないまま一覧に並ぶ。
ALTER TABLE vendor_assessments DROP CONSTRAINT IF EXISTS vendor_assessments_risk_rating_check;
ALTER TABLE vendor_assessments ADD CONSTRAINT vendor_assessments_risk_rating_check
    CHECK (risk_rating IN ('low', 'medium', 'high', 'critical'));

ALTER TABLE vendor_assessments DROP CONSTRAINT IF EXISTS vendor_assessments_recommendation_check;
ALTER TABLE vendor_assessments ADD CONSTRAINT vendor_assessments_recommendation_check
    CHECK (recommendation IS NULL OR recommendation IN ('approved', 'conditional', 'rejected'));

-- 098 の `status` には CHECK が無く、画面の 5 値と食い違っていても通る。
-- ここで閉じる。既存行は 'draft' 既定なので影響しない。
ALTER TABLE vendor_assessments DROP CONSTRAINT IF EXISTS vendor_assessments_status_check;
ALTER TABLE vendor_assessments ADD CONSTRAINT vendor_assessments_status_check
    CHECK (status IN ('draft', 'in_progress', 'completed', 'rejected', 'approved'));

-- ベンダーの素性。
ALTER TABLE third_party_vendors
    ADD COLUMN IF NOT EXISTS founding_year           INT,
    ADD COLUMN IF NOT EXISTS headquarters            TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS annual_revenue_estimate TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS public_company          BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS certifications          TEXT[] NOT NULL DEFAULT '{}';

-- 評価テンプレート。
--
-- 画面には「テンプレート」タブがあり `/templates` を読んでいたが、
-- **表そのものが無かった** ——タブは常に空だった。
CREATE TABLE IF NOT EXISTS vendor_assessment_templates (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    template_name TEXT NOT NULL,
    category      TEXT NOT NULL DEFAULT 'Other',
    -- sections: 画面の ScoringSection[] をそのまま入れる。
    sections      JSONB NOT NULL DEFAULT '[]',
    built_in      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vendor_assessments_status ON vendor_assessments(status);
CREATE INDEX IF NOT EXISTS idx_vendor_assessments_assessed ON vendor_assessments(assessed_at DESC);
