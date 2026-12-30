-- 620: 同じ名前の別製品が混ざっていた 7 製品の照合結果を引き直させる
--
-- 製品名だけで照合していたので、GNU tar に Node.js の部品（node-tar）の CVE が
-- 付いていた。判定はベンダーも見るようになった
-- （internal/scheduler/cpe_same_name.go）。保存済みの結果は古い判定のままなので、
-- 判定の世代を 0 に戻し、鮮度の期限（14 日）を待たずに引き直させる。
--
-- store.CPEJudgeVersion を上げないのは、全製品の引き直し（API キー無しで約 10 日）に
-- なり、そのあいだ関係の無い製品の新しい CVE まで見つからなくなるため。
--
-- product_known も消す。「NVD が知っている製品」の根拠が別製品だったことがある
-- （bolt は Bolt CMS と Puppet Bolt だけ）。引き直しと辞書の照会で決まり直す。
--
-- vulnerabilities とアラートには触らない。
UPDATE cpe_matches
   SET judged_by = 0, product_known = NULL
 WHERE product IN ('bolt', 'coreutils', 'curl', 'dash', 'git', 'snappy', 'tar');
