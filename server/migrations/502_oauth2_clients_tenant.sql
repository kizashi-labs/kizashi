-- Migration 502: OAuth2 クライアント（oauth2_clients）にテナントを持たせる（台帳 P1-4 残 2）
--
-- oauth2_clients にはテナント列が無く、/admin/oauth2 は adminMiddleware だけで
-- 守られていた。テナントの admin が全テナントのクライアント（名前・redirect_uri・
-- スコープ）を一覧でき、他社のクライアントの redirect_uri を自分の URL へ
-- 書き換え、シークレットをローテーションして新しい値を受け取り、無効化・削除
-- できた。
--
-- 既存の行は作成者（created_by）のテナントへ。作成者が分からない行は既定テナントへ。

ALTER TABLE oauth2_clients ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE oauth2_clients o
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE o.tenant_id IS NULL
   AND o.created_by = u.id
   AND u.tenant_id IS NOT NULL;

UPDATE oauth2_clients
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_oauth2_clients_tenant ON oauth2_clients (tenant_id);
