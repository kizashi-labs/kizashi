-- 561: ueba_baselines.sample_days は「日数」ではない。書くのをやめる。
--
-- ★**列の名前が中身を偽っていた。**
--
-- 121 がこの表を作ったとき `sample_days INT NOT NULL DEFAULT 30` だったが、
-- 書き手（internal/detection/anomaly_detector.go）は Welford の**標本数**
-- （MetricBaseline.SampleN）を sample_days と sample_count の**両方に同じ値で**
-- 入れていた。ベースラインの計算にそもそも「日」という概念が無い。
--
-- **実測 (2026-11-23、検証 EC2)**: 138 行のうち sample_days と sample_count が
-- 違う行は 0 件。既定値 30 のまま残っている行も 0 件。値としては完全な重複で、
-- 中身は標本数だった。
--
--   process_exec_count  最大 118,445   （324 年ぶんの「日数」）
--   network_bytes       最大 3,032,392 （8,300 年ぶん）
--
-- 画面には出していないが、`GET /api/v1/ueba/baselines` が `sample_days` として
-- 返していたので、API を使う側からは「32 万日ぶんの学習」に見えていた。
--
-- ★**DROP しない。** 古い世代の api / detection が明示的にこの列へ書くので、
-- 入れ替えの途中（全 5 サービスが揃うまでの数分）に INSERT が落ちる。
-- NULL を許し、既定値を外し、既存の値を NULL にする —— 旧実装は引き続き
-- 書けるが、**新しい実装は書かず、読む側も見ない**。

ALTER TABLE ueba_baselines ALTER COLUMN sample_days DROP NOT NULL;
ALTER TABLE ueba_baselines ALTER COLUMN sample_days DROP DEFAULT;

-- ★既定値 30 を外したので、放っておくと「30 日」という嘘が残る行はもう増えない。
--   既にある値は sample_count と同一（上の実測）なので、消しても失うものは無い。
UPDATE ueba_baselines SET sample_days = NULL WHERE sample_days IS NOT NULL;

COMMENT ON COLUMN ueba_baselines.sample_days IS
  '旧世代の列（migration 121）。中身は日数ではなく標本数だった。新しい実装は書かない。標本数は sample_count を見ること';
COMMENT ON COLUMN ueba_baselines.sample_count IS
  'ベースラインの標本数（Welford の SampleN）。日数ではない';
