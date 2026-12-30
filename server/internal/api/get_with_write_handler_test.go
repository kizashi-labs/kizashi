package api

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// 書き込みを行うハンドラが GET にも登録されていないこと。
//
// 実測 (2026-10-20): `/api/v1/containers/workloads/sync` が
// GET と POST の両方で `Container.UpsertWorkload` に向いていた。
// このハンドラは container_workloads に INSERT ... ON CONFLICT DO UPDATE
// を行うので、**GET で副作用がある**状態だった。GET は「安全」だと
// 扱われる前提で色々なものが勝手に叩く —— `<img src>`、リンクの
// プリフェッチ、クローラ、ブラウザの履歴復元、CDN の暖機。
// 認証付きの口でも、画面を開いているブラウザの資格情報が付くので
// 防げない。
//
// 検査の形: ルータのソースを走査し、**同じハンドラ式**が GET と
// 書き込みメソッド（POST/PUT/PATCH/DELETE）の両方に登録されていたら
// 落とす。同じ式なら同じ関数なので、「名前が似ている別物」を
// 取り違えることはない。
//
// この検査の死角（正直に書いておく）:
//   - GET にだけ登録された書き込みハンドラは見えない。書き込みかどうかは
//     ハンドラ名からは判定できない（`SyncStatus` や `UpdateCheck` は読み取り
//     専用で、名前で判定すると誤報になる）。
//   - ハンドラ式が変数や無名関数に包まれていると式が一致しないので外れる。
func TestNoWriteHandlerRegisteredOnGET(t *testing.T) {
	// 走査範囲そのものがゲートなので、ファイル名を手で並べない。
	// 列挙は router_sources_test.go の routeFiles に 1 本化されている
	// （`router*.go` + `routes*.go` の glob、下限 5 本）。この package の
	// route 検査群はすべてそこを通るので、ルータのファイルが増えれば
	// この検査の走査範囲も一緒に広がる。
	files := routeFiles(t)

	// GET で副作用があることが設計上正しい口。理由まで書く。
	//
	//	Phishing.TrackReport: 訓練メール中の「報告する」リンクを受信者が
	//	クリックして踏む口。メールのリンクは GET でしか飛べないので、
	//	GET で phishing_recipients.reported を立てるのが正しい。
	intentional := map[string]string{
		"s.handlers.Phishing.TrackReport": "訓練メールのリンクから踏まれるので GET が正",
	}

	reg := regexp.MustCompile(`\.(GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]*)"\s*,(.*)\)\s*$`)
	type site struct {
		method string
		file   string
		path   string
	}
	sites := map[string][]site{}
	for _, f := range files {
		for _, raw := range strings.Split(mustRead(t, f), "\n") {
			m := reg.FindStringSubmatch(strings.TrimSpace(raw))
			if m == nil {
				continue
			}
			args := strings.Split(m[3], ",")
			handler := strings.TrimSpace(args[len(args)-1])
			sites[handler] = append(sites[handler], site{method: m[1], file: f, path: m[2]})
		}
	}
	if len(sites) < 120 {
		t.Fatalf("登録が %d 件しか拾えていません（正規表現が合っていません）", len(sites))
	}

	handlers := make([]string, 0, len(sites))
	for h := range sites {
		handlers = append(handlers, h)
	}
	sort.Strings(handlers)

	for _, h := range handlers {
		var hasGET bool
		var writes []site
		for _, s := range sites[h] {
			switch s.method {
			case "GET":
				hasGET = true
			default:
				writes = append(writes, s)
			}
		}
		if !hasGET || len(writes) == 0 {
			continue
		}
		if _, ok := intentional[h]; ok {
			continue
		}
		var where []string
		for _, s := range sites[h] {
			where = append(where, s.method+" "+s.path+" ("+s.file+")")
		}
		t.Errorf("%s が GET と書き込みメソッドの両方に登録されています。GET は副作用なしでなければなりません（<img src>・プリフェッチ・クローラ・履歴復元が叩きます）:\n  %s",
			h, strings.Join(where, "\n  "))
	}
}
