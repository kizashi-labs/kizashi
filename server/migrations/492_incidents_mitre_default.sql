-- 492: incidents.mitre_tactic / mitre_tech に既定値 '' を与え、既存の NULL を埋める (#1198)
--
-- 両列は NULL 許容で既定値が無く（175 / 323）、API のインシデント作成
-- (store.IncidentStore.Insert) と cmd/seed は列を省くので NULL が入っていた。
-- 相関エンジンの一覧 (correlation.Engine.fetchIncidentsFromDB) はそれを string へ
-- スキャンして落ち、NULL 1 件で GET /api/v1/admin/incidents が丸ごと 500 になった。
--
-- 読む側は COALESCE で直してある。ここでは書く側を揃える: 省いた経路にも ''
-- が入るようにし、既にある NULL を '' にする。
--
-- NOT NULL にはしない。明示的に NULL を書く経路が将来できたとき、NOT NULL は
-- インシデントの INSERT そのものを失敗させる（インシデントが記録されない）。
-- 読む側が NULL に耐える以上、そちらの方が重い失敗になる。
ALTER TABLE incidents ALTER COLUMN mitre_tactic SET DEFAULT '';
ALTER TABLE incidents ALTER COLUMN mitre_tech   SET DEFAULT '';

UPDATE incidents SET mitre_tactic = '' WHERE mitre_tactic IS NULL;
UPDATE incidents SET mitre_tech   = '' WHERE mitre_tech   IS NULL;
