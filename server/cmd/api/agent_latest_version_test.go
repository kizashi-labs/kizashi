package main

import (
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 案内する版の決め方。
//
// **空のまま放置すると、エージェントは永久に更新されません。**
// `UpdateHandler.resolveUpdate` は先頭で `latestVersion == ""` を見て、
// 全エージェントに無条件で `{"up_to_date": true}` を返します。エラーでは
// ないので、エージェントは毎回問い合わせて毎回「最新です」と言われ、
// **何もせず正常終了します。**
//
// 検証EC2 で実際にそうなっていました（2026-08-31 実測）:
//
//	Windows  0.1.0            → {"up_to_date": true}
//	Linux    main-052c31cd    → {"up_to_date": true}
//
// downloads には 8/30 にビルドされた新しいバイナリが置かれているのに、
// 誰にも案内されていませんでした。この状態ではエージェント側の修正
// （例: PR #905 の IMDS 到達性）が端末に永久に届きません。
func TestResolveAgentLatestVersion(t *testing.T) {
	for _, tt := range []struct {
		name       string
		env, build string
		want       string
	}{
		{"環境変数が最優先", "1.5.0", "1.3.9", "1.5.0"},
		{"環境変数が無ければビルド版", "", "1.3.9", "1.3.9"},
		{"環境変数が空でビルド版も dev なら案内しない", "", "dev", ""},
		{"どちらも無ければ案内しない", "", "", ""},
		{"env が dev でも運用者の指定は尊重する", "dev", "1.3.9", "dev"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, source := resolveAgentLatestVersion(tt.env, "", tt.build)
			if got != tt.want {
				t.Errorf("resolveAgentLatestVersion(%q, %q) = %q, want %q",
					tt.env, tt.build, got, tt.want)
			}
			// **理由は必ず返すこと。** 起動ログでこれを出すことが、
			// 「案内するものが無い」と「設定し忘れ」を見分ける唯一の手段です。
			if source == "" {
				t.Error("source が空です。ログに理由が出せません")
			}
		})
	}
}

// **既定で無効にしないこと。**
//
// ビルド版が刻まれていれば、運用者が何も設定しなくても案内が働きます。
// 「設定しないと効かない安全装置は、設定し忘れと区別がつかない」——
// この repo で何度も踏んでいる形です。
func TestResolveAgentLatestVersionWorksWithoutConfiguration(t *testing.T) {
	got, _ := resolveAgentLatestVersion("", "", "1.3.9")
	if got == "" {
		t.Error("ビルド版が刻まれているのに案内しません。" +
			"設定し忘れでエージェントが永久に古いままになります")
	}
}

// dev を配らないこと。
//
// 未刻印の開発ビルドを案内すると、端末のバージョンが `dev` になります。
// 以後 `currentVersion == latestVersion` が成立し続けるので、**二度と
// 更新できなくなります。** 動かないより、動かして直せなくする方が悪い。
func TestResolveAgentLatestVersionDoesNotAdvertiseDev(t *testing.T) {
	if got, _ := resolveAgentLatestVersion("", "", "dev"); got != "" {
		t.Errorf("dev を案内しています (%q)。端末が dev に固定され、以後どの版とも比較できなくなります", got)
	}
}

// **署名待ちのあいだは、配っている署名済みの版を提示すること。**
//
// api を作り直すと、イメージの配布物は前の署名と食い違います。agentdist.Place は
// 配れている一式に触れずに新しい配布物を署名待ちへ回しますが、ここでビルド版を
// 提示すると「提示した版 1.4.23 / 署名済みマニフェスト 1.4.22」で、結局
// 全端末の更新が止まります（2026-10-05 18:54Z に起きた形）。
func TestHeldSignedVersionWinsOverBuildVersion(t *testing.T) {
	got, source := resolveAgentLatestVersion("", "1.4.22", "1.4.23")
	if got != "1.4.22" {
		t.Errorf("署名待ちなのにビルド版 %q を提示します（want 1.4.22）。"+
			"提示した版と配る中身がずれて、全端末の更新が止まります", got)
	}
	if source == "" {
		t.Error("source が空です")
	}
	// 運用者の明示は据え置きより強い（従来どおり「常に勝つ」）。
	if got, _ := resolveAgentLatestVersion("1.5.0", "1.4.22", "1.4.23"); got != "1.5.0" {
		t.Errorf("AGENT_LATEST_VERSION が勝っていません: %q", got)
	}
}

// main.go が**置き方を決めてから**版を決め、据え置いた版を渡していること。
//
// resolveAgentLatestVersion が正しくても、main が据え置いた版を渡さなければ
// ビルド版が提示され、作り直した瞬間に全端末の更新が止まる（直す前と同じ）。
// main は試験から呼べないので、ソースの形で留める。
func TestMainAdvertisesTheHeldVersion(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	src := srcscan.Code(b)
	place := strings.Index(src, "agentdist.Place(agentdist.BakedDir")
	resolve := strings.Index(src, "resolveAgentLatestVersion(")
	if place < 0 || resolve < 0 {
		t.Fatalf("agentdist.Place (%d) / resolveAgentLatestVersion (%d) の呼び出しが見つかりません", place, resolve)
	}
	if place > resolve {
		t.Error("版を決めたあとで配布物を置いています。据え置く版が版の決定に間に合いません")
	}
	if !strings.Contains(src[resolve:], `getEnv("AGENT_LATEST_VERSION", ""), placement.HeldVersion, Version)`) {
		t.Error("resolveAgentLatestVersion に placement.HeldVersion を渡していません。" +
			"署名待ちのあいだもビルド版を提示し、全端末の更新が止まります")
	}
	// 配布ディレクトリを直接上書きする経路を残さない（Place を迂回する）。
	if strings.Contains(src, "agentdist.Seed(") {
		t.Error("main.go が agentdist.Seed を直接呼んでいます。配れている署名済みの一式を上書きします")
	}
}
