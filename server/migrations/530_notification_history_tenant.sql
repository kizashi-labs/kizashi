-- 通知履歴にテナントを持たせる
--
-- 016 で作ったまま、notification_history にはテナント列が無かった。
-- GET /notification-history と /notification-history/stats は protected
-- （viewer も呼べる）で、store は表を絞らずに読んでいたので:
--
--   - **他テナントの通知の件名・本文・送信先チャンネル名・失敗理由**が一覧に
--     並んだ。件名はアラートのタイトル、本文は AI 要約で、ホスト名や
--     ルール名がそのまま入る
--   - 送信統計（件数・チャンネル別・日別）が全テナントの合算だった
--
-- 送る側（notification.Dispatcher）は 497 以降、アラートのテナントの
-- チャンネルにしか送らない。だから既存行のテナントは、まず**送り先
-- チャンネルの持ち主**で決まる。チャンネルが消えて channel_id が NULL に
-- なった行はアラートのテナントを継ぎ、どちらも無いもの（テスト送信、
-- 消えたチャンネルのアラート起因でない通知）は既定テナントへ（496 と同じ扱い）。
--
-- そのうえで NOT NULL にする —— 書き手が tenant_id を入れ忘れたとき、
-- 23502 ではっきり落ちる方を選ぶ（529 と同じ）。既定値は付けない:
-- 付けると、入れ忘れが「既定テナントの履歴」として黙って混ざる。

ALTER TABLE notification_history ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE notification_history h
   SET tenant_id = c.tenant_id
  FROM notification_channels c
 WHERE c.id = h.channel_id
   AND h.tenant_id IS NULL
   AND c.tenant_id IS NOT NULL;

UPDATE notification_history h
   SET tenant_id = a.tenant_id
  FROM alerts a
 WHERE a.id = h.alert_id
   AND h.tenant_id IS NULL
   AND a.tenant_id IS NOT NULL;

UPDATE notification_history
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE notification_history ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_notification_history_tenant_sent
    ON notification_history (tenant_id, sent_at DESC);
