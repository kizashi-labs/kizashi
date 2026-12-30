package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/edr-platform/server/internal/updater"
)

// 同じ版番号で中身の違う一覧を配らせない（scripts/release/publish-remote.sh が呼ぶ）。
//
// ★**版番号は実体を 1 つに決めない。** prepare は渡した SHA から組むので、
// 2 つのセッションが同じ版番号で違う中身を組めた。2026-11-20 の 1.4.50 では、
// 先に publish した方（#2041 が入っていない）が配られ、もう一方は印に断られて
// 残った。**印は「同時に触らない」しか見ないので、時間をずらせば 2 回目も
// 通っていた。** 端末の降格ガードは版番号の数値しか見ないので、同じ版番号の
// 別の中身は**端末にとって「更新なし」**になり、先に入った方が残り続ける。
//
// 断るのは「配布中の一覧と同じ版番号で、配布物の組（ファイル名と sha256）が違う」
// ときだけ。中身が同じなら通す —— 署名のし直し（signed_at が変わる）や、途中で
// 止まった publish の流し直しは正当である。版番号を変えるのが唯一の直し方なので、
// 断る側に上書きの口は作らない。
const exitSameVersionDifferentContent = 5

func readManifest(dir string) (updater.ReleaseManifest, error) {
	var m updater.ReleaseManifest
	// #nosec G304 -- dir は運用者が渡す配布ディレクトリ、ファイル名は固定。
	raw, err := os.ReadFile(filepath.Join(dir, updater.ReleaseManifestName))
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("%s を解釈できません: %w", updater.ReleaseManifestName, err)
	}
	return m, nil
}

func describeProvenance(m updater.ReleaseManifest) string {
	if p, ok := updater.ParseBuildProvenance(m.Notes); ok {
		return fmt.Sprintf("commit=%s built_by=%s created_at=%s", p.Commit, p.BuiltBy, m.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"))
	}
	return fmt.Sprintf("commit=（記載なし） created_at=%s", m.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"))
}

// artifactDiff は 2 つの一覧の配布物の組の違いを、人が読める行で返す。空なら同じ。
func artifactDiff(cur, next updater.ReleaseManifest) []string {
	a := map[string]string{}
	for _, x := range cur.Artifacts {
		a[x.Filename] = x.SHA256
	}
	b := map[string]string{}
	for _, x := range next.Artifacts {
		b[x.Filename] = x.SHA256
	}
	var out []string
	for name, sa := range a {
		sb, ok := b[name]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("  - %s（配布中にだけある）", name))
		case sa != sb:
			out = append(out, fmt.Sprintf("  ≠ %s  配布中 %s… / 今回 %s…", name, short(sa), short(sb)))
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			out = append(out, fmt.Sprintf("  + %s（今回にだけある）", name))
		}
	}
	sort.Strings(out)
	return out
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// runSameVersionGuard は incomingDir の一覧を currentDir（配布中）と突き合わせる。
// 配ってよければ 0、同じ版番号で中身が違えば 5。
func runSameVersionGuard(w io.Writer, incomingDir, currentDir, version string) int {
	next, err := readManifest(incomingDir)
	if err != nil {
		_, _ = fmt.Fprintf(w, "今回の一覧を読めません: %v\n", err)
		return 1
	}
	cur, err := readManifest(currentDir)
	if err != nil {
		// 配布中の一覧が無い・壊れているときは突き合わせる相手が無い。止めると
		// 壊れた配布を直す publish まで止まるので、言ってから通す。
		_, _ = fmt.Fprintf(w, "same_version=unknown 配布中の一覧を読めません（突き合わせずに通します）: %v\n", err)
		return 0
	}
	_, _ = fmt.Fprintf(w, "配布中: 版 %s %s\n", cur.Version, describeProvenance(cur))
	_, _ = fmt.Fprintf(w, "今回:   版 %s %s\n", next.Version, describeProvenance(next))
	if cur.Version != version {
		_, _ = fmt.Fprintln(w, "same_version=false")
		return 0
	}
	diff := artifactDiff(cur, next)
	if len(diff) == 0 {
		_, _ = fmt.Fprintln(w, "same_version=true same_content=true（中身は配布中と同じ。署名のし直しか流し直し）")
		return 0
	}
	_, _ = fmt.Fprintf(w, "same_version=true same_content=false\n"+
		"✗ 配布中の %s と同じ版番号で、中身の違う一覧です。配りません。\n"+
		"  端末の降格ガードは版番号しか見ないので、同じ版番号の別の中身は端末にとって「更新なし」になり、\n"+
		"  既に入った方が残り続けます。版番号を上げて組み直してください（server/VERSION）。\n", cur.Version)
	for _, l := range diff {
		_, _ = fmt.Fprintln(w, l)
	}
	return exitSameVersionDifferentContent
}
