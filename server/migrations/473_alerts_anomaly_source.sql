-- 473: alerts.anomaly_score の「書き手」を記録する。
--
-- この列には 2 つの書き手がいて、同じ 0–1 の数字に別の意味を入れている:
--
--   ueba   … enrichAnomalyScore が押す「その端末の累積行動リスク / 100」。
--            アラートの中身とは無関係に、検知エンジンを通った全アラートに付く。
--   zscore … AnomalyDetector が押す「プロセス実行頻度の z スコアを 0–1 に写像
--            した値」(normalizeZScore)。上限に張り付いて 1.0 になりやすい。
--
-- 331 で値域だけは 0–1 に揃えたが、**どちらの意味なのかは記録していなかった**。
-- そのため UEBA ボード (/api/v1/agents-anomaly-board) は
-- 「apt-config の頻度異常で 1.0」を「行動リスク 100%」として描いていた。
--
-- 既存行の埋め戻しはしない。ueba の値(リスク/100)と zscore の値は数値だけでは
-- 区別できず、推測で埋めると「測れていないもの」が測れたことになるため。
-- NULL = 由来不明。ボードは NULL をスコアの集計から外す(件数には出す)。
ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS anomaly_source TEXT;

COMMENT ON COLUMN alerts.anomaly_source IS
    'anomaly_score の由来: ueba(端末の累積行動リスク/100) | zscore(実行頻度の正規化z) | NULL(未記録・旧行)';

-- ボードは「直近7日・その端末・ueba 由来」だけを集計する。
CREATE INDEX IF NOT EXISTS idx_alerts_anomaly_ueba
    ON alerts (agent_id, created_at DESC)
    WHERE anomaly_source = 'ueba';
