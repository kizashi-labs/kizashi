package commands

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// fakeYARAPages は API の振る舞い（既定 50・上限 200 で丸め、total を返す）を写す。
func fakeYARAPages(t *testing.T, total int, serverCap int) func(string, interface{}) error {
	t.Helper()
	return func(path string, out interface{}) error {
		u, err := url.Parse(path)
		if err != nil {
			return err
		}
		q := u.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 {
			limit = 50
		}
		if limit > serverCap {
			limit = serverCap
		}
		offset, _ := strconv.Atoi(q.Get("offset"))
		var data []map[string]interface{}
		for i := offset; i < total && i < offset+limit; i++ {
			data = append(data, map[string]interface{}{
				"name": fmt.Sprintf("r%04d", i), "content": "rule r" + strconv.Itoa(i) + " { condition: true }",
				"severity": "medium", "enabled": true,
			})
		}
		raw, _ := json.Marshal(map[string]interface{}{"data": data, "total": total})
		return json.Unmarshal(raw, out)
	}
}

// 有効なルールを **全部** 取る。
//
// 実測 (2026-11-07, 検証環境): 有効な 1,227 本のうち先頭の 50 本だけで署名した一式が
// できた。API は limit 省略時に 50 本を返し、ここが 1 回しか取っていなかった。
func TestFetchEnabledYARARulesReadsEveryPage(t *testing.T) {
	saved := yaraPageGet
	t.Cleanup(func() { yaraPageGet = saved })

	for _, total := range []int{0, 1, 50, 200, 201, 1227} {
		yaraPageGet = fakeYARAPages(t, total, 200)
		rules, err := fetchEnabledYARARules()
		if err != nil {
			t.Fatalf("total=%d: %v", total, err)
		}
		if len(rules) != total {
			t.Errorf("total=%d なのに %d 本しか取れていない", total, len(rules))
		}
	}
}

// ページが途中で切れたら（total に届かないのに空が返る）、一式を作らない。
func TestFetchEnabledYARARulesRefusesAShortRead(t *testing.T) {
	saved := yaraPageGet
	t.Cleanup(func() { yaraPageGet = saved })

	yaraPageGet = func(path string, out interface{}) error {
		// total は 1227 と言うのに、2 ページ目から何も返さない API。
		if strings.Contains(path, "offset=0") {
			return fakeYARAPages(t, 1227, 200)(path, out)
		}
		raw, _ := json.Marshal(map[string]interface{}{"data": []interface{}{}, "total": 1227})
		return json.Unmarshal(raw, out)
	}
	if rules, err := fetchEnabledYARARules(); err == nil {
		t.Fatalf("途中で切れた取得で %d 本の一式を作ろうとした（エラーにならない）", len(rules))
	}
}

// 取得中にルールが更新されて並びがずれ、2 ページ目に取得済みのルールが戻ってくる形。
// 本数は total と合うので、本数の照合だけでは欠けた一式を通してしまう（PR #1789 のレビュー）。
func TestFetchEnabledYARARulesRefusesARepeatedRule(t *testing.T) {
	saved := yaraPageGet
	t.Cleanup(func() { yaraPageGet = saved })

	rule := func(i int) map[string]interface{} {
		return map[string]interface{}{"id": fmt.Sprintf("id-%04d", i), "name": fmt.Sprintf("r%04d", i),
			"content": "rule x { condition: true }", "enabled": true}
	}
	yaraPageGet = func(path string, out interface{}) error {
		var data []map[string]interface{}
		if strings.Contains(path, "offset=0") {
			for i := 0; i < 200; i++ {
				data = append(data, rule(i))
			}
		} else {
			// r0200 は更新されて先頭へ移り取りこぼされ、代わりに r0199 が繰り返される。
			data = append(data, rule(199))
		}
		raw, _ := json.Marshal(map[string]interface{}{"data": data, "total": 201})
		return json.Unmarshal(raw, out)
	}
	if rules, err := fetchEnabledYARARules(); err == nil {
		t.Fatalf("同じルールが 2 度返ったのに %d 本の一式を作ろうとした", len(rules))
	}
}
