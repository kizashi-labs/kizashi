-- 574: events と audit_logs の retention_days を、実際に消しているものに合わせる。
--
-- 573 で alerts を直したのと同じ食い違いが、残り 2 件にあった。
-- `data_retention_policies.retention_days` は 2 つのことを同時に言う:
--
--   画面の「消える見込み」     自動の掃除とは無関係に表示される
--   手動 purge の境界          loadPolicyCutoff を PurgePreview と Purge が読む
--
-- ★ だから**数字が合っていないと「押せば本当に消えるボタン」が嘘の境界で並ぶ**。
--
-- ## events: 30 → 90
--
-- 表は 30 日だが、events を消しているのは Timescale の保持ポリシーで
-- **90 日**（`002_timescale_events.sql` の
-- `add_retention_policy('events', INTERVAL '90 days')`。469 で実体が
-- `events_raw` へ移り、`events` はテナント境界のビューになったが、保持は
-- その実体に付いたまま。2026-12-02 の実測で `events_raw` は
-- 2026-09-03〜12-02 ＝ちょうど 90 日分だった）。
--
-- `events` ビューは `SELECT * FROM events_raw WHERE <テナント条件>` の
-- 単純な更新可能ビューなので、**手動 purge の DELETE は実体まで届く。**
-- 30 日のままだと、Timescale がまだ 60 日分残すつもりのものを、画面が
-- 「消える頃です」と言い、押せば本当に消える。
--
-- ## audit_logs: 180 → 無期限（NULL）
--
-- **何も消していない。** `cleanAuditLogs` は `AUDIT_RETAIN_DAYS` が
-- 設定されているときだけ動き、既定は 0（＝消さない）。検証 EC2 では
-- 環境変数は空だった。
--
-- ★**ここは alerts より重い。** 文書上の約束は:
--
--   docs/ops/ログ管理.md                    監査ログ（認証・操作） 3年   法的要件対応
--   docs/enterprise/データ居住要件.md        3年間保持（技術15）
--   docs/legal/セキュリティ質問票テンプレート.md  「保存期間は最低1年間です」
--
-- 表は 180 日だった。**3 年の約束と最低 1 年の回答の内側に、180 日で
-- 監査ログを消すボタンが管理画面に並んでいた**（自動では消えないので、
-- 約束は偶然守られていただけ）。
--
-- 合わせる先は「実際に起きていること」＝消さない。`retention_days` を
-- NULL にすると `loadPolicyCutoff` が
-- 「保持期間が無期限のため削除対象がありません」で断るので、**手動 purge の
-- 経路も閉じる。** 3 年の約束があるものを管理画面から 1 クリックで消せる
-- 状態の方が誤りである。
--
-- ★**約束の側を守る仕組みは、これでは入らない。** 誰かが容量のために
-- `AUDIT_RETAIN_DAYS=180` を置けば、黙って約束を割る。起動時に下限を
-- 検査するなどの手当ては別途（2026-12-02 時点で未着手。利用者に報告済み）。
--
-- ## 範囲
--
-- **移行で人の意図を踏み潰さない。** 動かすのは、種付けの値か検証 EC2 で
-- 実際に見つかった値のままの行だけ:
--
--   events       30 のままの行だけ（259 の種付け値）
--   audit_logs   365（259 の種付け値）または 180（検証 EC2 の実測値）の行だけ
--
-- 別の値になっている配備は、誰かが決めた結果なので触らない。その配備では
-- 上の 2 つの食い違いを自分で確かめること。
--
-- ★ この移行は `rules.content` を書かない。

UPDATE data_retention_policies
SET retention_days = 90, updated_at = NOW()
WHERE type = 'events' AND retention_days = 30;

UPDATE data_retention_policies
SET retention_days = NULL, updated_at = NOW()
WHERE type = 'audit_logs' AND retention_days IN (180, 365);
