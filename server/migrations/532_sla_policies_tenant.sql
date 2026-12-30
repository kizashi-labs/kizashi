-- SLA 方針にテナントを持たせる
--
-- 157 で作ったまま sla_policies にはテナント列が無かった。/admin/security-sla は
-- テナントの admin が呼べるので、どのテナントで足した方針も全テナントの一覧に
-- 並んだ。しかも方針はどこからも読まれておらず（判定に使われていなかった）、
-- 統計は書き手の無い sla_tracking を読んで 0 件のときに遵守率 100% を返していた。
--
-- 方針はテナントごとの SLA の時間として判定（handlers.alertSLA）に使うように
-- なったので、テナントで分ける。既存行には手掛かりが無いので既定テナントへ
-- （496 と同じ扱い。検証環境では 0 行）。NOT NULL にする —— 入れ忘れは 23502 で
-- 落ちる方を選ぶ（529〜531 と同じ）。
--
-- sla_tracking は書き手も読み手も無くなった。表は残す（消すのは別の判断）。

ALTER TABLE sla_policies ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

-- **既存の方針は無効にして移す。** 以前の方針はどこにも効いていなかったうえ、
-- どのテナントの admin が足したものか分からない。有効のまま既定テナントへ移すと、
-- 既定テナントの SLA の時間が、誰かが昔足した方針（作成時の既定は解決 24 時間・
-- 応答 60 分）に黙って変わる。必要なら既定テナントの admin が有効にし直す。
UPDATE sla_policies
   SET tenant_id = '00000000-0000-0000-0000-000000000001',
       enabled   = false
 WHERE tenant_id IS NULL;

ALTER TABLE sla_policies ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sla_policies_tenant
    ON sla_policies (tenant_id, severity, created_at DESC);
