package scheduler

import (
	"encoding/json"
	"testing"
)

// **修正版は `description` に入る。** 名前から想像しにくい構造で、ここを
// 取り違えると修正版が空になり、どの行も patched にならない（＝この機能が
// 丸ごと効かないのに、失敗としては現れない）。
//
// 応答は 2026-09-15 に ubuntu.com から実際に取得した形。
func TestParseUbuntuStatusesReadsFixedVersionFromDescription(t *testing.T) {
	raw := `{
	  "id": "CVE-2022-40303",
	  "packages": [{
	    "name": "libxml2",
	    "statuses": [
	      {"release_codename": "jammy",   "status": "released",     "description": "2.9.13+dfsg-1ubuntu0.2", "pocket": "security"},
	      {"release_codename": "lunar",   "status": "not-affected", "description": "2.9.14+dfsg-1.1"},
	      {"release_codename": "focal",   "status": "released",     "description": "2.9.10+dfsg-5ubuntu0.20.04.5"}
	    ]
	  }]
	}`
	var r ubuntuCVEResponse
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}

	got := parseUbuntuStatuses(&r)
	if len(got) != 3 {
		t.Fatalf("件数 %d（want 3）", len(got))
	}

	byCode := map[string]distroStatus{}
	for _, s := range got {
		byCode[s.Codename] = s
	}

	jammy := byCode["jammy"]
	if jammy.FixedVersion != "2.9.13+dfsg-1ubuntu0.2" {
		t.Errorf("jammy の修正版 = %q。**description から読むこと**", jammy.FixedVersion)
	}
	if jammy.Package != "libxml2" {
		t.Errorf("パッケージ名 = %q", jammy.Package)
	}

	// **`not-affected` の description をバージョンとして読まないこと。**
	// 読むと「その版で直っている」と誤解し、比較の材料が壊れる。
	lunar := byCode["lunar"]
	if lunar.FixedVersion != "" {
		t.Errorf("not-affected の修正版が %q になっています。"+
			"**released のときだけ description をバージョンとして読む**", lunar.FixedVersion)
	}
	if lunar.Status != "not-affected" {
		t.Errorf("status を畳んでいます: %q", lunar.Status)
	}
}

// リリースごとに修正版が違う。**混ぜると別リリースの版と比べることになる。**
func TestParseUbuntuStatusesKeepsReleasesApart(t *testing.T) {
	raw := `{"id":"CVE-X","packages":[{"name":"p","statuses":[
	  {"release_codename":"jammy","status":"released","description":"1.0-1ubuntu0.2"},
	  {"release_codename":"focal","status":"released","description":"0.9-1ubuntu0.5"}
	]}]}`
	var r ubuntuCVEResponse
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	got := parseUbuntuStatuses(&r)
	if len(got) != 2 {
		t.Fatalf("件数 %d", len(got))
	}
	for _, s := range got {
		switch s.Codename {
		case "jammy":
			if s.FixedVersion != "1.0-1ubuntu0.2" {
				t.Errorf("jammy: %q", s.FixedVersion)
			}
		case "focal":
			if s.FixedVersion != "0.9-1ubuntu0.5" {
				t.Errorf("focal: %q", s.FixedVersion)
			}
		default:
			t.Errorf("知らない codename: %q", s.Codename)
		}
	}
}

func TestParseUbuntuStatusesHandlesJunk(t *testing.T) {
	if got := parseUbuntuStatuses(nil); got != nil {
		t.Errorf("nil 応答で %v", got)
	}
	// 名前や codename が空のものは捨てる（キーにできない）。
	raw := `{"id":"CVE-Y","packages":[
	  {"name":"","statuses":[{"release_codename":"jammy","status":"released","description":"1.0"}]},
	  {"name":"p","statuses":[{"release_codename":"","status":"released","description":"1.0"}]}
	]}`
	var r ubuntuCVEResponse
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	if got := parseUbuntuStatuses(&r); len(got) != 0 {
		t.Errorf("空の名前/リリースを拾っています: %+v", got)
	}
}

// **判定の要。** 「入っている版 >= 修正版」なら修正済み。
//
// 実データ（検証環境 2026-09-15）で確かめる。ここが逆だと、
// **脆弱なままの端末を「修正済み」と言う**。
func TestBackportDecisionUsesRealData(t *testing.T) {
	for _, c := range []struct {
		name      string
		installed string
		fixed     string
		wantFixed bool
	}{
		{
			name:      "検証環境の libxml2（修正版より新しい）",
			installed: "2.9.13+dfsg-1ubuntu0.12",
			fixed:     "2.9.13+dfsg-1ubuntu0.2",
			wantFixed: true,
		},
		{
			name:      "修正版とちょうど同じ",
			installed: "2.9.13+dfsg-1ubuntu0.2",
			fixed:     "2.9.13+dfsg-1ubuntu0.2",
			wantFixed: true,
		},
		{
			name:      "修正版より古い（まだ脆弱）",
			installed: "2.9.13+dfsg-1ubuntu0.1",
			fixed:     "2.9.13+dfsg-1ubuntu0.2",
			wantFixed: false,
		},
		{
			name:      "上流が古い（まだ脆弱）",
			installed: "2.9.12+dfsg-1ubuntu9",
			fixed:     "2.9.13+dfsg-1ubuntu0.2",
			wantFixed: false,
		},
	} {
		gotFixed := CompareDebVersion(c.installed, c.fixed) >= 0
		if gotFixed != c.wantFixed {
			t.Errorf("%s: 入っている版 %q / 修正版 %q → 修正済み=%v（want %v）。"+
				"**逆だと脆弱な端末を安全と言います**",
				c.name, c.installed, c.fixed, gotFixed, c.wantFixed)
		}
	}
}

// キルスイッチ。既定は有効で、"false" だけが止める。
func TestDistroFixCheckEnabled(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"", true}, {"true", true}, {"0", true}, {"no", true},
		{"false", false}, {"FALSE", false}, {" false ", false},
	} {
		if got := DistroFixCheckEnabled(c.in); got != c.want {
			t.Errorf("DistroFixCheckEnabled(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}
