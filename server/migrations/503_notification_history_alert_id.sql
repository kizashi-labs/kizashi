-- Migration 503: 通知履歴に、どのアラートの通知かを持たせる
--
-- `notification_history` は channel_id / subject / body / status しか持たず、
-- **どのアラートの通知なのかを記録していなかった。**
--
-- そのため「下限以上のアラートのうち、通知されなかったものはどれか」を
-- 答えられない。実測 (2026-09-29, 検証EC2) で日次の点検スクリプトが
--
--   下限以上のアラート(24h): 257   通知(24h): 254
--
-- と出しているが、**その 3 件を特定する手段が無い。** 件数の比較では
-- 「3 件落ちた」と「3 件落ちて 3 件重複した」を区別できない
-- （CSPM webhook で同じ形を踏んでいる —— 送信ごとのカウンタでは
-- 「一部だけ死んでいる」を検出できなかった）。
--
-- 送信側 (`notification.Dispatcher.Notify`) は `*AlertNotification` を
-- 受け取っており、**その中の AlertID を持ったまま捨てていた。**
-- 新しい問い合わせは要らない。
--
-- NULL を許す: 既存行には辿る先が無く、アラート起因でない通知
-- （テスト送信など）も同じ表に入る。**NOT NULL にすると、そちらが
-- 書けなくなって黙って消える。**
--
-- 参照は張らない: alerts は保持期間で消える（最古 2026-04-05、741,460 行）。
-- 外部キーにすると、アラートを消すときに履歴まで道連れになるか、
-- 削除が止まる。**履歴は履歴として残す。**

ALTER TABLE notification_history ADD COLUMN IF NOT EXISTS alert_id UUID;

-- 「このアラートは通知されたか」を引くための索引。
-- 点検は「下限以上のアラート」側から LEFT JOIN するので、こちら側に要る。
CREATE INDEX IF NOT EXISTS idx_notification_history_alert_id
    ON notification_history (alert_id)
 WHERE alert_id IS NOT NULL;
