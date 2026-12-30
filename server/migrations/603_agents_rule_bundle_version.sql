-- 603_agents_rule_bundle_version.sql
--
-- 端末が**適用した**ルールバンドルの版（台帳 P4-21 の残り 1）。
--
-- 端末はハートビートの応答で**配っている版**（rule_bundle_version）を受け取る
-- だけで、自分が適用した版を申告していなかった。サーバにも置く欄が無く、
-- どの端末に一式が届いたかは、端末のログを SSM で読むしか確かめられなかった
-- （2026-12-11 に検証端末 3 台が止まってからは、それもできない）。
--
-- ハートビート（gRPC は x-rule-bundle-version のメタデータ、REST は JSON の
-- rule_bundle_version）で受け、管理画面（YARA ルール）が公開中の版と並べる。
--
-- NULL は「申告が無い」（この欄より前の版の端末か、まだ一式を持っていない
-- 端末）。**空の申告では上書きしない**（store.UpdateRuleBundleVersion）ので、
-- 古い版に戻した端末が前の値を消すことはない —— 代わりに
-- rule_bundle_reported_at が止まるので、画面は「最後に申告した時刻」を出す。

ALTER TABLE agents ADD COLUMN IF NOT EXISTS rule_bundle_version     TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS rule_bundle_reported_at TIMESTAMPTZ;

-- ★ingestion は列単位の権限で書く（migration 560）。gRPC のハートビートが
-- この 2 列を UPDATE するので、足さないと `permission denied for table agents`
-- (42501) になる（577・595 と同じ形）。
GRANT INSERT (rule_bundle_version, rule_bundle_reported_at) ON agents TO edr_ingest;
GRANT UPDATE (rule_bundle_version, rule_bundle_reported_at) ON agents TO edr_ingest;
