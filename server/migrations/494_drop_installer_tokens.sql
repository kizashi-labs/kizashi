-- Migration 494: installer_tokens を捨てる（台帳 P1-13）
--
-- 206 で作ったこの表は、**サーバのどこでも照合されていなかった。** 管理画面が
-- 発行・一覧・失効し、そのトークンをインストールコマンドに埋めていたが、
-- エージェントの登録で照合するのは settings.enrollment_token だけで
-- （store.AgentStore.SignCSR）、ダウンロードの経路は認証していない。
-- そのため、この表のトークンを渡したコマンドはどの OS でも登録に失敗していた。
--
-- 画面は登録トークンに切り替え、API（/api/v1/admin/installer/tokens）も削除した。
-- 残っていた行は、何の権限も与えない文字列でしかない。
--
-- 索引 idx_installer_tokens_created_at は表と一緒に消える。

DROP TABLE IF EXISTS installer_tokens;
