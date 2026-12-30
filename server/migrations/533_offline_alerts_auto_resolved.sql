-- 端末の復帰で閉じたオフラインのアラートを 'auto_resolved' に直す
--
-- ResolveAgentOfflineAlerts（store/agents.go）は、端末から便りが戻ると
-- 「エージェントオフライン」のアラートを 'resolved' で閉じていた。仕組みが閉じた
-- ものは 'auto_resolved' にする約束（stale_alert_closer・agent_health_alerter）で、
-- ここだけが揃っていなかった。そのため SLA（handlers.alertSLA）は「端末が戻るまで
-- の時間」を解決時間として数え、status='resolved' を人の解決として数える集計にも
-- 入っていた。検証環境では過去分が 4,347 件（heartbeat 3,389・custom 958）あり、
-- どれにも状態変更の記録（alert_status_changes）が無い = 人が閉じたものではない。
--
-- 直すのは、件名がオフラインのもの（ResolveAgentOfflineAlerts と同じ
-- '%オフライン%'。「エージェントオフライン」と dead_agent_cleanup の
-- 「エージェント長時間オフライン」）で、'resolved'、重複排除で統合されていない
-- （merged_into が NULL）、人が解決した記録の無いもの。人が画面から閉じたものは
-- store.UpdateAlert が記録を残すので、ここに当たらない。
--
-- alerts は FORCE RLS だが、テナントを名乗らずに当てる（459・491 と同じ）。
-- BYPASSRLS の無い所有者で当てると 0 行で終わる（害は無く、直らないだけ）。

UPDATE alerts a
   SET status = 'auto_resolved'
 WHERE a.title LIKE '%オフライン%'
   AND a.status = 'resolved'
   AND a.merged_into IS NULL
   AND NOT EXISTS (
       SELECT 1 FROM alert_status_changes s
        WHERE s.alert_id = a.id AND s.to_status = 'resolved');
