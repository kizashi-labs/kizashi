-- anomaly_scores.suppressed
--
-- 頻度異常検知器 (internal/detection/anomaly.go) は、z 閾値を超えた候補を
-- すべて anomaly_scores に記録したうえで、「平均 1 回/時 未満のプロセスの
-- 小規模な増加」をアラート化の直前に落としています。後から閾値を測り直せる
-- 生データを残すための意図的な設計です。
--
-- 一方で行動ベースライン画面 (internal/behavioral/enrich.go) はこの表を
-- そのまま「逸脱」として読んでいたため、アラート側が捨てたノイズ —— SSH
-- ログインのたびに動く update-motd-* / who / date —— が端末の異常として
-- 表示されていました。検証EC2 実測では 1 台あたり 4 万件規模。
--
-- 落としたかどうかを記録することで、生データを残したまま読み出し側で
-- 同じ判断を再現できるようにします。既存行は判定材料 (avg_count) を
-- 保持していないため再判定できません。FALSE のまま残します。
ALTER TABLE anomaly_scores
    ADD COLUMN IF NOT EXISTS suppressed BOOLEAN NOT NULL DEFAULT FALSE;

-- 逸脱一覧は「抑制されていない直近のもの」だけを引きます。
CREATE INDEX IF NOT EXISTS idx_anomaly_agent_live
    ON anomaly_scores (agent_id, detected_at DESC)
    WHERE NOT suppressed;
