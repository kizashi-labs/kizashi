-- Migration 524: エンドポイントタグを「一級の存在」にする
--
-- これまでタグは **割り当て表から導出されるだけ**だった。endpoint_tags は
-- (agent_id, tag, color) の割り当てで、タグ定義の表は無く、一覧
-- (GET /endpoints/tags/all) は `GROUP BY tag, color` で作っていた。
--
-- そのため画面の 2 つの操作が成立していなかった:
--
--   POST   /endpoints/tags/all        タグを作る   → **置き場所が無い**
--   DELETE /endpoints/tags/all/:id    タグを消す   → **id が存在しない**
--
-- どちらもルートが無く 404 だったが、呼び出し側の onError が onSuccess と
-- 同じ処理（ダイアログを閉じて入力を消す）だったので、**作成できたように
-- 見えていた**。台帳 server/internal/api/testdata/frontend_route_gaps.txt の
-- 2 行がこれ。
--
-- さらに一覧そのものも噛み合っていなかった。サーバは {tag, color,
-- agent_count} を返し、画面は {id, name, color, endpoint_count} を期待して
-- いた —— **color 以外すべて名前が違い、id は返っていない**。本番では
-- タグ名も台数も undefined で、USE_MOCK のときだけ綺麗に見えていた。
--
-- ## 何を足すか
--
-- 割り当て表 (endpoint_tags) は**そのまま残す**。タグ名で参照する今の形を
-- 壊すと bulk-add / bulk-remove / 端末ごとの取得まで作り直しになる。
-- 定義表を足すことで:
--
--   - まだ誰にも付いていないタグが存在できる（「作る」の置き場所）
--   - id が本物になる（「消す」が成立する）
--   - 定義の無い既存の割り当ても一覧に出続ける（後方互換）
--
-- ## テナントの列を持たせない理由
--
-- テナンシは「顧客ごと 1 インスタンス」で、タグはそのインスタンスの語彙。
-- agent_id も tenant_id も持たないので、
-- internal/store/tenant_policy_ratchet_test.go の台帳（テナント列を持つのに
-- RLS が無い表）の対象外になる。**持たせるなら読み手の棚卸しが先**で、
-- それはこの変更の範囲ではない。
--
-- ## 削除の意味
--
-- 画面の確認ダイアログは「このタグを N 台のエンドポイントから削除します。
-- この操作は元に戻せません」と言う。**定義と割り当ての両方を消す**のが
-- 画面の約束なので、FK を ON DELETE CASCADE にはしない（割り当ては名前で
-- 参照しているため、handler が同じトランザクションで両方消す）。

CREATE TABLE IF NOT EXISTS endpoint_tag_definitions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  color TEXT NOT NULL DEFAULT '#6b7280',
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 名前で引く（割り当ては名前で参照している）。大小文字は区別する ——
-- endpoint_tags.tag も区別しており、片方だけ畳むと一覧と割り当てが食い違う。
CREATE UNIQUE INDEX IF NOT EXISTS idx_endpoint_tag_definitions_name
  ON endpoint_tag_definitions(name);

-- 既にある割り当てから定義を起こす。**これをしないと、今あるタグは
-- すべて id を持たないままで、消せない。**
--
-- 同じ名前に色が複数あり得る（ON CONFLICT (agent_id, tag) DO UPDATE SET color
-- で後から上書きされるため）。一番多く使われている色を採る。
INSERT INTO endpoint_tag_definitions (name, color)
SELECT tag, color FROM (
  SELECT tag, color,
         ROW_NUMBER() OVER (PARTITION BY tag ORDER BY COUNT(*) DESC, color) AS rn
  FROM endpoint_tags
  GROUP BY tag, color
) ranked
WHERE rn = 1
ON CONFLICT (name) DO NOTHING;
