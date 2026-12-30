-- Migration 578: alerts.rule_key —— 「どの規則・検知器が鳴らしたか」の安定した鍵（台帳 P4-28）
--
-- alerts.rule_id は rules(id) への UUID の外部キーなので、`rules` 表に行を持つ
-- 規則しか入れられない。Go の builtin Sigma（sigma_builtins.go）と Go 専用の
-- 検知器（*Detector / *Scorer / スケジューラ）は行を持たないので、これまで
-- rule_id は NULL で、どれが鳴らしたのかを題名から推すしかなかった。
--
-- 実測 (2026-12-06、検証 EC2、30 日): 10,275 件のうち 4,243 件（41.3%）が rule_id 空。
--
-- 値の形（書き手が必ず埋める。ゲートは detection/alert_rule_key_gate_test.go）:
--   rule:<rules.id>        rules 表の規則（rule_id と同じものを指す）
--   builtin:<Sigma の題名>  Go の builtin Sigma
--   detector:<名前>        Go の検知器・スケジューラ・取り込み口
--
-- rule_id は変えない（FK・dedup・InertRules・MonitorFP はそちらを読む）。
-- 既存行の埋め戻しはしない（台帳 P4-28 に費用と判断を書いた）。NULL は
-- 「この列ができる前の行」を意味する。
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS rule_key TEXT;

-- 規則ごとの勘定（誤検知の調整）で引く。rule_id 側の索引（278）と同じ形。
CREATE INDEX IF NOT EXISTS idx_alerts_rule_key_created
    ON alerts (rule_key, created_at)
    WHERE rule_key IS NOT NULL;
