-- 573: alerts の retention_days を、実際に消している掃除役と同じ 180 に合わせる。
--
-- ## なぜ
--
-- 259 がこの行を 90 で入れたが、**90 日で消すものは何もいない。**
-- 自動の掃除は `scheduler.DataRetentionCleaner` が `ALERT_RETAIN_DAYS`
-- （既定 180）で回しており、`data_retention_policies` を読まない。
--
-- その結果、この列は 2 つのことを同時に言っていた:
--
--   画面の「消える見込み」        90 日 —— **嘘。** 自動では 180 日まで消えない
--   手動 purge / 予告の境界       90 日 —— **本当。** loadPolicyCutoff が読む
--
-- 実測 (2026-12-02、検証 EC2):
--
--   180 日より古くて「終わっている」もの        0 件
--    90 日より古くて「終わっている」もの   682,223 件
--
-- つまり、**画面は「68 万行がもう消える頃です」と言い続け、押せば本当に消える
-- ボタンがその隣にあった**。消えるのは検知率測定の証跡（resolved 55 万件・
-- auto_resolved 23 万件）で、ATT&CK 検知率の再測定はやり直せない。
-- 180 据え置きは 2026-12-02 の利用者判断（docs/ops/バックアップ・リストア.md §3-1-1）。
--
-- ## 範囲
--
-- **90 のままの行だけ**を動かす。誰かが意図して別の値にしていたら触らない
-- （移行で人の判断を踏み潰さない）。新規の配備では 259 が 90 を入れた直後に
-- これが 180 へ直すので、最初から揃う。
--
-- ## 揺り戻しの止め方
--
-- ここの 180 と `cmd/api/main.go` の `getEnvInt("ALERT_RETAIN_DAYS", 180)` が
-- 離れたら、また画面が嘘をつく。`internal/envcheck` の
-- TestAlertsRetentionDisplayMatchesTheCleaner が両方を読んで突き合わせる。
--
-- ★ この移行は `rules.content` を書かない（rulepack に上書きされる類ではない）。

UPDATE data_retention_policies
SET retention_days = 180, updated_at = NOW()
WHERE type = 'alerts' AND retention_days = 90;
