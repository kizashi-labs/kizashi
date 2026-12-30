package api

import "testing"

// /compliance/{frameworks,score/:framework_id,evidence,evidence/:control_id} は
// 外した（台帳 P1-4 残 6）。4 経路とも compliance_frameworks / compliance_controls /
// compliance_evidence を絞らずに読み書きしており、2 テナント構成で実測すると、
// テナント A の analyst が証跡を 1 件書くだけでテナント B の ISO 27001 のスコアが
// 0.0 → 14.3 に変わり、B は A の書いた証跡を読めた。表にはテナント列も RLS も
// 無いので、edr_app 接続（RLS 有効）でも同じだった。
//
// 画面（frontend）・SDK・モバイルのどれも呼んでいなかった。画面のスコアは
// /compliance/scores（別の handler）から来る。戻すならテナント列を足して
// 絞ってから。
func TestTheTenantlessComplianceReportRoutesAreGone(t *testing.T) {
	s := newTestServer(t)

	gone := map[string]bool{
		"GET /api/v1/compliance/frameworks":           true,
		"GET /api/v1/compliance/score/:framework_id":  true,
		"POST /api/v1/compliance/evidence":            true,
		"GET /api/v1/compliance/evidence/:control_id": true,
	}
	for _, r := range s.router.Routes() {
		if gone[r.Method+" "+r.Path] {
			t.Errorf("テナントで絞らない経路がまた登録されています: %s %s", r.Method, r.Path)
		}
	}
}
