-- 招待（user_invitations）のテナントを、招いた人のテナントに揃える。
--
-- /admin/invitations は本文の tenant_id をそのまま使い、空なら受諾時に既定
-- （運用者）テナントへ入れていた。どのテナントの管理者でも、別テナント——
-- tenant_id を空にすれば運用者のテナント——へ管理者を招けた。以後は呼び手の
-- テナントに入り、別テナントへ招けるのは運用者だけ（handler）。
--
-- users は FORCE ROW LEVEL SECURITY なので、テナントを名乗らない接続からの
-- 結合は（BYPASSRLS の無い所有者では）0 行になり、この migration は黙って何も
-- しない。トランザクションの中だけ 'system' を名乗る（ランナーは 1 本ごとに
-- トランザクションを張る）。
SELECT set_config('app.tenant_id', 'system', true);

-- 0) 監査用: 受諾済みの招待のうち、招かれた人が招いた人と別のテナントにいるもの。
--    この修正の前に昇格した利用者の手掛かり。数だけ出す（直すのは人が判断する）。
DO $$
DECLARE n int;
BEGIN
  SELECT COUNT(*) INTO n
    FROM user_invitations i
    JOIN users inviter ON inviter.id = i.invited_by
    JOIN users invitee ON lower(invitee.email) = lower(i.email)
   WHERE i.accepted_at IS NOT NULL
     AND invitee.tenant_id IS DISTINCT FROM inviter.tenant_id;
  IF n > 0 THEN
    RAISE NOTICE '546: 招いた人と別のテナントで受諾された招待が % 件あります（user_invitations と users を照合して確かめてください）', n;
  END IF;
END $$;

-- 1) まだ受諾されていないテナントの無い招待は、招いた人のテナントに埋める
--    （正当な招待はこれで今までどおり受諾できる）。受諾済みの行は書き換えない
--    （過去の記録を残す）。招いた人が分からないものは空のまま残り、受諾を断る。
UPDATE user_invitations i
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE i.tenant_id IS NULL
   AND i.accepted_at IS NULL
   AND i.invited_by = u.id
   AND u.tenant_id IS NOT NULL;

-- 2) まだ受諾されていない招待のうち、招いた人と別のテナント宛てのものは消す。
--    運用者の正当な招待（新しいテナントの最初の管理者）も消える —— 運用者の
--    テナントは環境変数（PLATFORM_TENANT_ID）で変えられ、ここからは読めないので、
--    見分けずに全部消して招待し直してもらう方が安全（招待はすぐ出し直せる）。
DELETE FROM user_invitations i
 USING users u
 WHERE i.accepted_at IS NULL
   AND i.invited_by = u.id
   AND i.tenant_id IS DISTINCT FROM u.tenant_id;
