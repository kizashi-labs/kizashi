-- 505: エージェント更新の段階配布（カナリア）
--
-- 2026-09-29 の 1.4.20 は署名済みの release.json 1 つで全端末へ同時に届き、
-- 後退が 2 件（RHEL 機の 3 時間途絶、Windows のファイル監視の全停止）出た。
-- 1 台に先に配って数時間見ていれば、どちらも 1 台の被害で止まっていた。
--
-- 版ごとに 1 行。update-check（UpdateHandler）がこの行を見て、配る対象の
-- 端末にだけ更新を提示する。対象外には、今でも返している {"up_to_date": true}
-- を返すので、古い agent も含めて全版がそのまま従う。
--
-- 段階の情報を release.json に入れなかったのは、agent が DisallowUnknownFields
-- で読むため（項目を足すと古い agent が全部更新できなくなる）。
--
-- migration 182 の update_policy（rollout_percent など）は単一行で版の履歴を
-- 持てず、しかも誰も読んでいなかったので使わない。
--
-- テナント列を持たないのは、配る版が配備全体で 1 つだから（update_policy と同じ）。
-- 変更は運用者だけ（/admin/agent-rollout は platformOperatorMiddleware の下）。

CREATE TABLE IF NOT EXISTS agent_rollouts (
    version        TEXT PRIMARY KEY,
    -- canary: canary_hosts の端末だけに配る / all: 全端末 / halted: 誰にも配らない
    stage          TEXT        NOT NULL DEFAULT 'canary'
                   CHECK (stage IN ('canary', 'all', 'halted')),
    -- 小文字のホスト名。agent_id でないのは、更新で ID が変わることがあるから
    -- （1.4.20 で WIN-ENDPOINT-02 が変わった）。
    canary_hosts   TEXT[]      NOT NULL DEFAULT '{}',
    started_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    stage_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    stage_changed_by TEXT      NOT NULL DEFAULT '',
    halted_reason  TEXT        NOT NULL DEFAULT ''
);
