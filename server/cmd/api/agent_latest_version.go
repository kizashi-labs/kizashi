package main

// resolveAgentLatestVersion decides which version the server advertises to
// agents on `GET /api/v1/agents/:id/update-check`.
//
// It returns the version and a short reason describing where it came from. The
// reason is logged at startup so "nothing to offer" and "nobody configured it"
// can be told apart — they produce the same silence otherwise.
//
// 優先順位:
//
//  1. AGENT_LATEST_VERSION   運用者が明示した版。常に勝つ
//  2. 据え置いた署名済みの版   作り直したイメージの配布物が署名待ちで、配布
//     ディレクトリが前の署名済みの一式のままのとき（agentdist.Place の held）。
//     **配っている中身の版を提示します** —— ここでビルド版を提示すると、
//     提示した版と配る中身がずれて全端末の更新が止まります（それを避ける
//     ために据え置いたのに）
//  3. api 自身のビルド版      api と agent は同じ Dockerfile の同じ VERSION から
//     焼かれるので、api の版 = 配布される agent の版
//  4. 何も無い               案内しない（呼び出し側が警告を出す）
//
// `dev` を案内しない理由: 未刻印の開発ビルドを配ると、端末のバージョンが
// `dev` になり、以後どの版とも比較できなくなります（`currentVersion ==
// latestVersion` で永久に「最新」と判定される）。**動かないより、動かして
// 二度と直せなくする方が悪い**ので、ここは案内しない側に倒します。
func resolveAgentLatestVersion(envValue, heldVersion, buildVersion string) (version, source string) {
	if envValue != "" {
		return envValue, "AGENT_LATEST_VERSION"
	}
	if heldVersion != "" {
		return heldVersion, "署名済みの版を据え置き（作り直した配布物は署名待ち）"
	}
	if buildVersion == "" || buildVersion == "dev" {
		return "", "AGENT_LATEST_VERSION が未設定で、ビルド版も未刻印(dev)"
	}
	return buildVersion, "api のビルド版から導出"
}
