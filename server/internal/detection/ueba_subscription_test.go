package detection

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// UEBA が分岐を持つイベント種別は、必ずパイプラインが購読していること。
//
// **これは「実行されていない緑」を潰すための検査です。**
//
// uebaEventMetrics は純粋関数なので、ueba_features_test.go は種別ごとの分岐を
// 直接呼んで確かめられます。ところが実運用でその関数に届くのは
// AlertPipeline が購読した種別だけで、購読は eventTypeCategories のキーから
// 導出されます。**両者がずれると、検査は緑のまま分岐が一度も実行されません。**
//
// 実際に起きていました (2026-09-02 発見): `service_installed` の分岐は
// process_exec_count に寄与するはずが、この種別が eventTypeCategories に
// 無いため一度も届いていませんでした。検証環境では 7 日で 6,147 件の
// service_installed イベントが流れていました。
//
// さらに質が悪いのは、その分岐のコメントが **別の理由での是正**
// （`imagePath` → `image_path` の取り違え）を記録していたことです。
// フィールド名は直っても、イベントは届いていませんでした。
func TestUEBABranchesAreSubscribed(t *testing.T) {
	src, err := os.ReadFile("alert_pipeline.go")
	if err != nil {
		t.Fatalf("alert_pipeline.go を読めません: %v", err)
	}
	body := string(src)

	i := strings.Index(body, "func uebaEventMetrics(")
	if i < 0 {
		t.Fatal("uebaEventMetrics が見つかりません。**走査が届いていない緑**です。" +
			"関数を改名・移動したなら、この検査も一緒に直すこと")
	}
	end := strings.Index(body[i+10:], "\nfunc ")
	if end < 0 {
		end = len(body) - i - 10
	}
	fn := body[i : i+10+end]

	// `case "process":` / `case "auth", "login":` のいずれの形も拾う。
	caseRe := regexp.MustCompile(`(?m)^\tcase (.+):$`)
	strRe := regexp.MustCompile(`"([a-z_]+)"`)

	var branches []string
	for _, m := range caseRe.FindAllStringSubmatch(fn, -1) {
		branches = append(branches, extractQuoted(strRe, m[1])...)
	}
	if len(branches) < 2 {
		t.Fatalf("uebaEventMetrics から case を %d 個しか読めていません。"+
			"**走査が届いていない緑**です", len(branches))
	}

	var missing []string
	for _, et := range branches {
		if _, ok := eventTypeCategories[et]; !ok {
			missing = append(missing, et)
		}
	}
	sort.Strings(missing)
	for _, et := range missing {
		t.Errorf("uebaEventMetrics は %q の分岐を持ちますが、eventTypeCategories に "+
			"ありません。AlertPipeline の購読はこの表のキーから導出されるので、"+
			"**このイベントは届かず、分岐は一度も実行されません**（指標が黙って 0 に"+
			"なるだけで、例外もログも出ません）。sigma_category.go に追加すること", et)
	}
}

func extractQuoted(re *regexp.Regexp, s string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}
