-- 584: events.event_type に 'network_close'（接続の終わり）を許す。
--
-- agent は接続の終わりに、その接続の通信量（bytes_sent / bytes_recv の合計）を
-- 載せたイベントを 1 件送る（proto の EVENT_TYPE_NETWORK_CLOSE）。それまで
-- network イベントの bytes_sent / bytes_recv は**全 4 台・全件 0** だった —— どの
-- OS の agent にも通信量を数える経路が無かった（実測 2026-12-08、検証 EC2）。
--
-- 接続の始まり（'network'）と別の種別にしたのは、network を「1 接続 1 件」として
-- 数える検知が多いから（RDP ブルートフォースの件数ルール、ビーコンの間隔、
-- 画面の COUNT(*) など）。同じ種別で終わりをもう 1 件送ると、これらが二重に
-- 数える。読むのは通信量を見る検知だけにする（detection の exfilVol）。
--
-- ★ events はビュー（469）。制約は events_raw に付いている。ビューに
--   ALTER TABLE ... CONSTRAINT は打てないので、こちらを相手にする。
-- ★ **置換ではなく追記。** 今の定義を読み、無いものだけを足す（442 と同じ形）。
--   定義を書き直すと、この file の後に他の migration が足した値を落とす。
-- ★ 冪等。既に入っていれば何もしない。

DO $migration$
DECLARE
  tbl      regclass := COALESCE(to_regclass('public.events_raw'), to_regclass('public.events'));
  cur_def  text;
  arr_body text;
BEGIN
  IF tbl IS NULL THEN
    RAISE EXCEPTION 'events_raw も events も見つかりません';
  END IF;

  SELECT pg_get_constraintdef(c.oid) INTO cur_def
    FROM pg_constraint c
   WHERE c.conname = 'events_event_type_check'
     AND c.conrelid = tbl
   LIMIT 1;

  -- 制約が無い環境では何も制限されていないので、足す必要が無い。
  IF cur_def IS NULL THEN
    RETURN;
  END IF;

  IF position('''network_close''' in cur_def) > 0 THEN
    RETURN;
  END IF;

  arr_body := substring(cur_def from 'ARRAY\[(.*)\]');
  IF arr_body IS NULL THEN
    RAISE EXCEPTION 'events_event_type_check has an unexpected shape, refusing to rewrite: %', cur_def;
  END IF;
  arr_body := arr_body || format(', %L::text', 'network_close');

  EXECUTE format('ALTER TABLE %s DROP CONSTRAINT events_event_type_check', tbl);
  EXECUTE format(
    'ALTER TABLE %s ADD CONSTRAINT events_event_type_check CHECK (event_type = ANY (ARRAY[%s]))',
    tbl, arr_body);
END
$migration$;
