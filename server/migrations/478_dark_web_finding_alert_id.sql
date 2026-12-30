-- 478: ダークウェブ検出から作ったアラートの id を検出側に持たせる。
--
-- 画面の「アラート作成」は `POST /api/v1/alerts` を呼んでいたが、その宛先は
-- サーバのどこにも登録されていない。押すたびに 404 で、アラートは一度も
-- 作られていなかった（画面の <PageSaveFailed /> が帯を出すので、黙って
-- 消えてはいない）。
--
-- 送っていた中身も `alerts` 表には入らない。dark_web_findings.severity は
-- TEXT ('critical'|'high'|'medium'|'low') だが alerts.severity は
-- SMALLINT CHECK (1..10) で、画面は文字列のまま送っていた。深刻度の写像は
-- サーバが持つべきなので、専用ルートに移す。
--
-- この列は「もう作ったか」を持つ。二度押しで同じ検出から二重にアラートが
-- 鳴るのを防ぎ、画面はボタンを「アラート表示」に変えられる。
ALTER TABLE dark_web_findings
    ADD COLUMN IF NOT EXISTS alert_id UUID;

COMMENT ON COLUMN dark_web_findings.alert_id IS
    'この検出から作成したアラートの id。NULL = 未作成。POST /api/v1/dark-web/findings/:id/alert が埋める';
