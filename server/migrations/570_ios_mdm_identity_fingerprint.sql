-- iOS MDM の端末の身元（証明書）の指紋を覚える（台帳 P1-24）。
--
-- CheckIn の TokenUpdate / CheckOut と指示の受け口（/mdm/ios/server）は、
-- 端末の UDID の一致だけで受け付けていた。UDID を知っていれば誰でも、端末の
-- 管理を外す・プッシュの宛先を書き換える・その端末宛ての指示を受け取ることが
-- できた。
--
-- プロファイルを配るときに端末ごとの証明書を作って入れ（PKCS#12）、
-- SignMessage=true で端末に Mdm-Signature を付けさせる。サーバは配った証明書の
-- SHA-256 を覚え、署名した証明書がぴったり一致するときだけ受け付ける。
--
--	mdm_enrollment_tokens.identity_cert_sha256   プロファイルを配ったときに作った証明書
--	mobile_devices.identity_cert_sha256          Authenticate で、その証明書を端末に紐づける
--
-- ★**列が空の端末（この migration より前に登録された端末）は断る。** 署名を
-- 照合する相手が無いので、UDID だけの受け付けに戻さない。登録し直しになる。
-- 検証環境の該当は 1 台で、手で入れた試験用の行だった（2026-11-29 実測）。
ALTER TABLE mdm_enrollment_tokens ADD COLUMN IF NOT EXISTS identity_cert_sha256 TEXT;
ALTER TABLE mobile_devices        ADD COLUMN IF NOT EXISTS identity_cert_sha256 TEXT;
