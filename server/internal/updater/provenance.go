package updater

import (
	"fmt"
	"regexp"
	"strings"
)

// ─── 配る一式の出どころ（どのコミットから・誰が組んだか） ────────────────
//
// release.json には長らく**どのコミットから組んだかが書かれていなかった**。
// 版番号・release.json・控えの名前・agent_rollouts はどれも「1.4.50」と言うが、
// 同じ版番号を 2 つのセッションが別々の SHA から組めたので、**配られた 1.4.50 に
// #2041 が入っていない**ことを、本体の文字列を grep するまで誰も言えなかった
// （2026-11-20。CLAUDE.md「同じ版番号を 2 つのセッションが別々に組める」）。
//
// ★**新しい JSON の項目にはしない。** 端末は release.json を
// `DisallowUnknownFields` で読む（agent/internal/updater/manifest.go）ので、
// 項目を 1 つ足すと、**それを知らない全端末が更新を見送り、しかも更新の経路が
// これ自身なので新しい agent を配って直すこともできない**（signed_by を入れた
// ときに 1 か月かけて移行した理由。docs/ops/リリース署名手順.md「署名者の記録」）。
//
// そこで、**全ての端末が既に知っている `notes` の末尾に 1 行で書く。** notes は
// 一覧の一部なので**署名の対象**で、書き換えれば署名検証で落ちる。端末は notes を
// 読み捨てるので、この行が増えても**倒れ方は何も変わらない**
// （agent/internal/updater/manifest_provenance_test.go が実物のバイト列で確かめる）。
//
// 組んだ時刻は書かない。`created_at` が同じもの（releasegen が一覧を作った時刻 =
// 組み終えた時刻）で、2 か所に書くと食い違いうる。
//
// 書式（notes の最後の行）:
//
//	build-provenance: commit=<40 桁の SHA> built_by=<名乗り>

// BuildProvenancePrefix は notes の中で出どころを表す行の頭。
const BuildProvenancePrefix = "build-provenance: "

// BuildProvenance は一式をどこから組んだか。
type BuildProvenance struct {
	Commit  string // 組んだコミット（40 桁の小文字 16 進）
	BuiltBy string // 組んだ主体の名乗り（SSM_COMMENT の 1 語目。空白を含まない）
}

var (
	commitRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	builtByRe = regexp.MustCompile(`^[^\s=]{1,128}$`)
	provLine  = regexp.MustCompile(`^` + regexp.QuoteMeta(BuildProvenancePrefix) +
		`commit=([0-9a-f]{40}) built_by=([^\s=]{1,128})$`)
)

// Validate は書き込む前に形を確かめる。読めない行を書くと、後で「出どころの
// 記載が無い」と区別できなくなる。
func (p BuildProvenance) Validate() error {
	if !commitRe.MatchString(p.Commit) {
		return fmt.Errorf("コミットは 40 桁の小文字 16 進で渡してください: %q", p.Commit)
	}
	if !builtByRe.MatchString(p.BuiltBy) {
		return fmt.Errorf("組んだ主体の名乗りは空白と = を含まない 1 語にしてください: %q", p.BuiltBy)
	}
	return nil
}

func (p BuildProvenance) line() string {
	return BuildProvenancePrefix + "commit=" + p.Commit + " built_by=" + p.BuiltBy
}

// AppendBuildProvenance は notes の末尾に出どころの行を足す。
//
// notes に既に出どころの行があれば断る。2 行あると、どちらが本物か読む側が
// 決められない（ParseBuildProvenance は最後の行を読むが、書く側で作らせない）。
func AppendBuildProvenance(notes string, p BuildProvenance) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	if strings.Contains(notes, BuildProvenancePrefix) {
		return "", fmt.Errorf("リリースノートに既に %q の行があります。出どころは --commit / --built-by で渡してください",
			strings.TrimSpace(BuildProvenancePrefix))
	}
	notes = strings.TrimRight(notes, "\n")
	if notes == "" {
		return p.line(), nil
	}
	return notes + "\n" + p.line(), nil
}

// ParseBuildProvenance は notes から出どころの行を読む。無ければ ok=false
// （この仕組みより前の一覧。1.4.59 まで）。
func ParseBuildProvenance(notes string) (BuildProvenance, bool) {
	lines := strings.Split(notes, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		m := provLine.FindStringSubmatch(strings.TrimRight(lines[i], "\r"))
		if m != nil {
			return BuildProvenance{Commit: m[1], BuiltBy: m[2]}, true
		}
	}
	return BuildProvenance{}, false
}
