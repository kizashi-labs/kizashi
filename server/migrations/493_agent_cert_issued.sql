-- 493_agent_cert_issued.sql
--
-- Enroll が「この ID に証明書を渡したか」を記録する列 (P1-13)。
--
-- それまでは cert_not_after が NULL かどうかで判定していたが、NULL は
-- 「一度も発行していない」を意味しない:
--   - 246 は cert_not_after を足しただけで既存行を埋めていない。246 より前に
--     登録した端末は、有効な証明書を持ったまま NULL。
--   - Enroll は cert_not_after の保存に失敗しても警告だけで証明書を返していた。
-- NULL の ID は登録トークンを持つ者に引き継がせるので、証明書を持つ端末の
-- 証明書を他人が取れてしまう。
--
-- cert_issued_at は Enroll が署名の **前** に 1 文で立てる（立てられなければ
-- 署名しない）。cert_pubkey_sha256 は、その ID を取った CSR の公開鍵。応答が
-- 届かなかった端末が同じ鍵で登録し直したときだけ、同じ ID で再発行する。

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS cert_issued_at     TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS cert_pubkey_sha256 TEXT;

-- 証明書の期限を記録済みの行は発行済み。公開鍵は分からないので NULL のまま
-- （= 同じ ID での再発行は更新トークン経由に限る）。
--
-- 246 より前に登録して期限が記録されていない行は、ハートビートが作った行と
-- 区別できないので、ここでは埋めない（P1-13 の残りに記録）。
UPDATE agents
SET cert_issued_at = COALESCE(updated_at, NOW())
WHERE cert_not_after IS NOT NULL
  AND cert_issued_at IS NULL;
