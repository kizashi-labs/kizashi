-- 484: ディストリビューションの修正状況（Ubuntu Security / USN）
--
-- CPE 照合は**上流バージョンしか見られない**。Ubuntu の
-- `2.9.13+dfsg-1ubuntu0.12` は上流 2.9.13 なので、上流 2.9.13 に影響する CVE は
-- すべて「該当」と出る。しかし `ubuntu0.12` の部分にセキュリティ修正が
-- **バックポート**されていれば、その端末は実際には安全。
--
-- 実例（2026-09-15 実測）:
--
--	CVE-2022-40303 / libxml2 / jammy → released 2.9.13+dfsg-1ubuntu0.2
--	検証環境に入っているのは          2.9.13+dfsg-1ubuntu0.12
--	→ 修正版より新しいので **修正済み**（CPE では「該当」と出る）
--
-- この表は Ubuntu Security API から取った「どのリリースのどの版で直ったか」を
-- 保持する。判定（入っている版と比べる）は scheduler 側で行う。
CREATE TABLE IF NOT EXISTS distro_fix_status (
    cve_id        TEXT NOT NULL,
    -- ディストリのパッケージ名（`libxml2` など）。CPE の product とは別物で、
    -- **こちらが在庫の name と直接対応する**。
    package       TEXT NOT NULL,
    -- リリース名（`jammy` / `focal` / `noble` …）。
    -- **リリースごとに修正版が違う**ので、ここを混ぜると別リリースの版と
    -- 比べて「修正済み」と誤って言うことになる。
    codename      TEXT NOT NULL,

    -- Ubuntu が返す状況。そのまま保持する（語彙を勝手に畳まない）。
    --   released      その版で修正済み
    --   not-affected  そのリリースは影響を受けない
    --   needed        未修正
    --   ignored / deferred / DNE など
    status        TEXT NOT NULL,

    -- status='released' のときの修正版。それ以外は空。
    fixed_version TEXT NOT NULL DEFAULT '',

    synced_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (cve_id, package, codename)
);

CREATE INDEX IF NOT EXISTS idx_distro_fix_lookup
    ON distro_fix_status(package, codename, cve_id);
CREATE INDEX IF NOT EXISTS idx_distro_fix_synced
    ON distro_fix_status(synced_at);

-- ── 判定の足跡を vulnerabilities に残す ─────────────────────────────────────
--
-- **`status='patched'` にするだけでは「なぜ patched なのか」が残らない。**
-- 人が見て「CPE では該当だが、ディストリが直していた」と分かるようにする。
ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS distro_fixed_version TEXT NOT NULL DEFAULT '';

COMMENT ON COLUMN vulnerabilities.distro_fixed_version IS
    'ディストリがこの CVE を修正した版。空 = 未判定または未修正。値がある行は status=patched になる';
