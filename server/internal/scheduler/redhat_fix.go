package scheduler

// Red Hat が直したかを確かめる（Red Hat Security Data API）。
//
// Ubuntu 側（distro_fix_sync.go）と同じ問題が RHEL にもある。実測（2026-12-30、
// 検証 EC2 の RHEL 10.1）: 重大の未対応 21 件のうち sudo・libxml2・openssl の 3 件は、
// 修正版より新しい版が入っているのに「該当」のまま残っていた。照会先が Ubuntu しか
// 無かったため。
//
// ## Ubuntu と違うところ
//
// **RHEL は小さな版（10.0・10.1・10.2）ごとに修正版を出す。** 1 つの修正版より新しい
// だけでは「修正済み」と言えない。実例（CVE-2026-10536 / curl）:
//
//	10.0 の延長サポート  8.12.1-1.el10_0.11
//	10.2                8.12.1-4.el10_2.7
//	10.1 の端末にある版  8.12.1-2.el10_1.2 → 10.0 の修正版より新しいが、直っていない
//
// だから次のように倒す（迷ったら脆弱側に残す）:
//
//   - 通常版（製品名がちょうど "Red Hat Enterprise Linux N"）の修正版だけを読む。
//     延長サポート（EUS・AUS・E4S など）の版は使わない
//   - 端末の小さな版までに出た修正版の**すべて**以上のときだけ「修正済み」
//   - Red Hat がその版を未修正（Affected・Fix deferred など）と書いていれば直っていない

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const redHatCVEURL = "https://access.redhat.com/hydra/rest/securitydata/cve"

// redHatCodenamePrefix は distro_fix_status.codename での RHEL の印。
// "rhel10.2"（小さな版が分かる）か "rhel9"（大きな版しか分からない）になる。
const redHatCodenamePrefix = "rhel"

// redHatCVEResponse は応答から必要な部分だけ。
type redHatCVEResponse struct {
	AffectedRelease []struct {
		ProductName string `json:"product_name"`
		CPE         string `json:"cpe"`
		Package     string `json:"package"`
	} `json:"affected_release"`
	PackageState []struct {
		ProductName string `json:"product_name"`
		FixState    string `json:"fix_state"`
		PackageName string `json:"package_name"`
	} `json:"package_state"`
}

var (
	redHatMainProduct = regexp.MustCompile(`^Red Hat Enterprise Linux (\d+)$`)
	// `curl-0:8.12.1-4.el10_2.7`。モジュール（`nodejs:20-8090…`）やコンテナは当たらない。
	redHatPackage  = regexp.MustCompile(`^(.+)-(\d+):([^-:]+-[^-:]+)$`)
	redHatCPEMinor = regexp.MustCompile(`:enterprise_linux:\d+\.(\d+)`)
	redHatDistTag  = regexp.MustCompile(`\.el\d+_(\d+)`)
)

func decodeRedHatStatuses(body io.Reader) ([]distroStatus, error) {
	var r redHatCVEResponse
	if err := json.NewDecoder(body).Decode(&r); err != nil {
		return nil, err
	}
	return parseRedHatStatuses(&r), nil
}

// parseRedHatStatuses は応答を (パッケージ, 版) ごとの一覧に均す。
func parseRedHatStatuses(r *redHatCVEResponse) []distroStatus {
	if r == nil {
		return nil
	}
	type key struct{ pkg, codename string }
	index := map[key]int{}
	var out []distroStatus

	for _, s := range r.PackageState {
		m := redHatMainProduct.FindStringSubmatch(strings.TrimSpace(s.ProductName))
		name, state := strings.TrimSpace(s.PackageName), strings.TrimSpace(s.FixState)
		if m == nil || name == "" || state == "" {
			continue
		}
		k := key{name, redHatCodenamePrefix + m[1]}
		if _, dup := index[k]; dup {
			continue
		}
		index[k] = len(out)
		out = append(out, distroStatus{Package: name, Codename: k.codename, Status: state})
	}
	for _, a := range r.AffectedRelease {
		m := redHatMainProduct.FindStringSubmatch(strings.TrimSpace(a.ProductName))
		p := redHatPackage.FindStringSubmatch(strings.TrimSpace(a.Package))
		if m == nil || p == nil {
			continue
		}
		fixed := p[3]
		if p[2] != "0" {
			fixed = p[2] + ":" + fixed
		}
		codename := redHatCodenamePrefix + m[1]
		if minor := redHatCPEMinor.FindStringSubmatch(a.CPE); minor != nil {
			codename += "." + minor[1]
		} else if minor := redHatDistTag.FindStringSubmatch(fixed); minor != nil {
			codename += "." + minor[1]
		}
		k := key{p[1], codename}
		ds := distroStatus{Package: p[1], Codename: codename, Status: "released", FixedVersion: fixed}
		i, dup := index[k]
		switch {
		case !dup:
			index[k] = len(out)
			out = append(out, ds)
		case out[i].Status == redHatNotAffected,
			// 同じ版に修正が 2 回出ることがある（pam の el9_6）。新しい方が完全な修正。
			out[i].Status == "released" && CompareRPMVersion(fixed, out[i].FixedVersion) > 0:
			out[i] = ds
		}
	}
	return out
}

const redHatNotAffected = "Not affected"

// redHatFixed は、端末に入っている版がすべて修正済みかと、根拠にした修正版を返す。
//
// installed が複数あるのは、同じ名前の版違いが同時に入るとき。1 つでも古ければ
// 直っていない。
func redHatFixed(osVersion string, installed []string, statuses []distroStatus) (string, bool) {
	major, minor, ok := RHELRelease(osVersion)
	if !ok || len(installed) == 0 {
		return "", false
	}
	base := redHatCodenamePrefix + strconv.Itoa(major)
	var newest string
	for _, s := range statuses {
		switch {
		case s.Codename == base:
			if s.Status == redHatNotAffected {
				continue
			}
			if s.Status != "released" {
				return "", false
			}
			// 小さな版が分からない修正版。端末に関係しうるので、満たすことを求める。
		case strings.HasPrefix(s.Codename, base+"."):
			m, err := strconv.Atoi(strings.TrimPrefix(s.Codename, base+"."))
			if err != nil || m > minor || s.Status != "released" {
				continue
			}
		default:
			continue
		}
		if s.FixedVersion == "" {
			return "", false
		}
		if newest == "" || CompareRPMVersion(s.FixedVersion, newest) > 0 {
			newest = s.FixedVersion
		}
	}
	if newest == "" {
		return "", false
	}
	for _, v := range installed {
		if strings.TrimSpace(v) == "" || CompareRPMVersion(v, newest) < 0 {
			return "", false
		}
	}
	return newest, true
}

// redHatFixes は修正済みと言える RHEL の行を集める。
func (d *DistroFixSync) redHatFixes(ctx context.Context) (fixes []distroFix, scanErrs int) {
	// カーネルは対象にしない。新しい版を入れても、再起動するまで古い版が動いている。
	rows, err := d.pool.Query(ctx, `
		SELECT v.id::text, v.cve_id, v.affected_package, COALESCE(a.os_version, ''),
		       ARRAY(SELECT COALESCE(es.version, '') FROM endpoint_software es
		              WHERE es.agent_id = v.agent_id AND es.name = v.affected_package),
		       array_agg(f.codename      ORDER BY f.codename),
		       array_agg(f.status        ORDER BY f.codename),
		       array_agg(f.fixed_version ORDER BY f.codename)
		  FROM vulnerabilities v
		  JOIN agents a ON a.id = v.agent_id
		  JOIN distro_fix_status f
		    ON f.cve_id = v.cve_id AND f.package = v.affected_package
		   AND f.codename LIKE 'rhel%'
		 WHERE v.match_source = 'cpe_upstream_distro'
		   AND v.status = 'open'
		   AND v.affected_package NOT LIKE 'kernel%'
		   AND a.os_type = 'linux'
		 GROUP BY v.id, v.cve_id, v.affected_package, v.agent_id, a.os_version
	`)
	if err != nil {
		fail(ctx, err, "ディストリ修正状況: Red Hat の判定対象を読めませんでした")
		return nil, 0
	}
	defer rows.Close()

	for rows.Next() {
		var id, cveID, pkg, osVersion string
		var installed, codenames, states, fixed []string
		if err := rows.Scan(&id, &cveID, &pkg, &osVersion, &installed, &codenames, &states, &fixed); err != nil {
			scanErrs++
			fail(ctx, err, "ディストリ修正状況: Red Hat の判定対象の行を読めませんでした")
			continue
		}
		statuses := make([]distroStatus, len(codenames))
		for i := range codenames {
			statuses[i] = distroStatus{Package: pkg, Codename: codenames[i], Status: states[i], FixedVersion: fixed[i]}
		}
		if version, ok := redHatFixed(osVersion, installed, statuses); ok {
			fixes = append(fixes, distroFix{id, cveID, pkg, pkg, strings.Join(installed, ", "), version})
		}
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "ディストリ修正状況: Red Hat の判定対象の読み出しが途中で終わりました")
	}
	return fixes, scanErrs
}

// saveRedHatStatuses は 1 つの CVE の状況を入れ替える。
//
// 上書きではなく入れ替えるのは、直ったときに Red Hat が「未修正」の項目を消すため。
// 古い行が残ると、直った後もずっと「未修正」と読む。
func (d *DistroFixSync) saveRedHatStatuses(ctx context.Context, cveID string, sts []distroStatus) (int, error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // Commit 後の Rollback は何もしない

	if _, err := tx.Exec(ctx,
		`DELETE FROM distro_fix_status WHERE cve_id = $1 AND codename LIKE 'rhel%'`, cveID); err != nil {
		return 0, fmt.Errorf("古い状況を消せませんでした: %w", err)
	}
	n := len(sts)
	if n == 0 {
		// 引いた事実を残す。残さないと毎周回で同じ CVE を引き直す。
		sts = []distroStatus{{Codename: redHatCodenamePrefix, Status: "unknown"}}
	}
	for _, s := range sts {
		if _, err := tx.Exec(ctx, `
			INSERT INTO distro_fix_status (cve_id, package, codename, status, fixed_version, synced_at)
			VALUES ($1, $2, $3, $4, $5, NOW())
		`, cveID, s.Package, s.Codename, s.Status, s.FixedVersion); err != nil {
			return 0, err
		}
	}
	return n, tx.Commit(ctx)
}
