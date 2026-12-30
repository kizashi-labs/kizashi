package agentdist

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/edr-platform/server/internal/updater"
)

// StagedDirName は、署名待ちの配布物を置く配布ディレクトリ内の場所です。
//
// **ビルドと配布を分けるための置き場です。** api を作り直すと、イメージが焼いた
// 配布物は前の署名と必ず食い違います。以前は Seed が配布中のファイルを上書き
// していたので、作り直した瞬間に `edr_agent_manifest_deliverable` が 0 になり、
// **再署名するまで全端末の自動更新が止まりました**（2026-09-10 に 2 回・計 7 時間、
// 2026-10-05 18:54Z に 1 回）。署名は人がオフラインの鍵で付けるので、
// 「作り直したら直ちに再署名」は、検証 EC2 を複数のセッションで共有している限り
// 守られ続けません。
//
// いまは、**配れている署名済みの一式があるときは、それに触れません。** イメージの
// 配布物は `.staged/<版>/` に展開し、提示する版も署名済みの版のまま据え置きます
// （提示した版と配る中身はずれない —— Seed が守ろうとしていた性質は残ります）。
// 署名し終えた一式は、次の api 起動で配布ディレクトリへ入れ替わります（Place）。
//
// 先頭の `.` は Caddy の一覧や releasegen の走査に紛れないためです。releasegen は
// ディレクトリを読み飛ばすので、配布ディレクトリ側の一覧にこの中身は載りません。
const StagedDirName = ".staged"

// Place の結果の種類。
const (
	// PlaceNoBaked: イメージに配布物が無い（開発時のローカル実行など）。何もしていない。
	PlaceNoBaked = "no_baked"
	// PlaceInSync: 配布中の中身がイメージと同じ。何も書いていない。
	PlaceInSync = "in_sync"
	// PlaceSeeded: 配れている署名済みの一式が無かったので、従来どおりイメージを
	// 配布ディレクトリへ展開した（イメージが正）。
	PlaceSeeded = "seeded"
	// PlaceHeld: 配れている署名済みの一式を守り、イメージの配布物は署名待ちとして
	// `.staged/<版>/` に置いた。提示する版は HeldVersion。
	PlaceHeld = "held"
	// PlacePromoted: 署名済みの `.staged/<版>/` を配布ディレクトリへ入れ替えた。
	PlacePromoted = "promoted"
)

// Placement は Place が何をしたかです。
type Placement struct {
	Mode string
	// Written は**配布ディレクトリで**書き換えたファイルです（seeded / promoted）。
	// held では空 —— 配布中のものに触れていないことが、この仕組みの要点です。
	Written []string
	// StagedDir は held のとき署名待ちの一式を置いた場所です。
	StagedDir string
	// HeldVersion は held のとき**配り続けている署名済みの版**です。
	// update-check はこの版を提示します（ビルド版ではない）。
	HeldVersion string
}

// Place はイメージが焼いた配布物 (srcDir) を配布ディレクトリ (dstDir) に置きます。
// version はこのイメージの版（= api のビルド版）で、署名待ちの置き場の名前と、
// 入れ替えてよいかの照合に使います。
//
// 判定の順:
//
//  1. イメージの配布物が無い → 何もしない
//  2. 配布中の中身がイメージと同じ → 何もしない（残っている `.staged` は古いので消す）
//  3. `.staged/<版>/` に、**このイメージと同じ中身**へ正しく署名された一式がある
//     → 配布ディレクトリへ入れ替える（promoted）
//  4. 配布ディレクトリに**配れている**署名済みの一式がある
//     → それに触れず、イメージの配布物を `.staged/<版>/` に置く（held）
//  5. それ以外（マニフェストが無い・署名が合わない・既に食い違っている）
//     → 従来どおりイメージを配布ディレクトリへ展開する（seeded）
//
// 5 を「マニフェストが無いとき」だけにしないのは、**守る価値のある一式が無い**から
// です。既に配れていない状態で配布中のものを据え置いても誰も更新できず、署名する人は
// 配布ディレクトリそのものに署名する従来の手順を踏めば済みます。
func Place(srcDir, dstDir, version string) (Placement, error) {
	if _, err := os.Stat(srcDir); os.IsNotExist(err) {
		_, err := Seed(srcDir, dstDir) // 何もしないことの記録は Seed が出す
		return Placement{Mode: PlaceNoBaked}, err
	}

	stagedRoot := filepath.Join(dstDir, StagedDirName)
	differ, err := differingFiles(srcDir, dstDir)
	if err != nil {
		return Placement{}, err
	}
	if len(differ) == 0 {
		// ★**「同じ」には守った名前も入ります。** 守った名前が配布中の一覧に
		// 載っていないと、その variant の端末は更新を受け取れないのに、ここは
		// in_sync（＝何もしなくてよい）と報告し、置き場まで片付けます。
		// **誰も直さない行き止まり**になるので、名指しで警告します。
		warnUnlistedPreserved(srcDir, dstDir)
		err := removeStaged(stagedRoot, "配布中の中身がイメージと同じになったため")
		return Placement{Mode: PlaceInSync}, err
	}

	stagedDir := filepath.Join(stagedRoot, stagedSlot(version))

	// 3) 署名済みの一式を入れ替える
	promotable, err := readyToPromote(srcDir, stagedDir, dstDir, version)
	if err != nil {
		return Placement{}, err
	}
	if promotable {
		written, err := promote(stagedDir, dstDir)
		if err != nil {
			return Placement{Mode: PlacePromoted, Written: written}, err
		}
		if err := removeStaged(stagedRoot, "入れ替えが済んだため"); err != nil {
			return Placement{Mode: PlacePromoted, Written: written}, err
		}
		slog.Info("署名済みの配布物を配布ディレクトリへ入れ替えました",
			"version", version, "from", stagedDir, "dst", dstDir, "replaced", len(written))
		return Placement{Mode: PlacePromoted, Written: written}, nil
	}

	// 4) 配れている一式を守る
	if served, ok := servedSetIntact(dstDir); ok {
		if err := clearOtherSlots(stagedRoot, filepath.Base(stagedDir)); err != nil {
			return Placement{}, err
		}
		w, err := Seed(srcDir, stagedDir)
		if err != nil {
			return Placement{}, fmt.Errorf("agentdist: stage: %w", err)
		}
		carried, err := carryOver(dstDir, srcDir, stagedDir)
		if err != nil {
			return Placement{}, err
		}
		w = append(w, carried...)
		// ★**守ると決めた名前は、配布中のバイトで置き場を上書きします。**
		// Seed はイメージの弱い複製を置くので、そのまま署名すると一覧は
		// 「配らない中身」のダイジェストを載せます（promote が本体を飛ばすため）。
		kept, err := carryPreserved(dstDir, srcDir, stagedDir)
		if err != nil {
			return Placement{}, err
		}
		w = append(w, kept...)
		if len(w) > 0 {
			// 中身を書き換えたなら、そこにあった一覧と署名は別の中身に対するもの。
			// 残すと「署名済み」に見えて、入れ替えの照合で落ちるまで誰も気づかない。
			for _, n := range []string{updater.ReleaseManifestName, updater.ReleaseManifestSigName} {
				if err := os.Remove(filepath.Join(stagedDir, n)); err != nil && !os.IsNotExist(err) {
					return Placement{}, fmt.Errorf("agentdist: stage: %w", err)
				}
			}
		}
		if versionNotRaised(served, version) {
			// ★版を上げずに main から作り直すと、毎回ここに来ます（エージェントは
			// 新しいコードで焼かれ、版は署名済みのまま）。署名する番ではないので
			// WARN にしません —— 毎回の起動で出る WARN は、本当の署名待ちを埋めます。
			slog.Info(StagedVersionNotRaisedMsg,
				"serving", served, "image_version", version, "staged_dir", stagedDir,
				"differs", len(differ))
		} else {
			slog.Warn(StagedAwaitingSignatureMsg,
				"serving", served, "image_version", version, "staged_dir", stagedDir,
				"differs", differ, "hint", "docs/ops/リリース署名手順.md")
		}
		return Placement{Mode: PlaceHeld, StagedDir: stagedDir, HeldVersion: served}, nil
	}

	// 5) 従来どおり（イメージが正）
	if err := removeStaged(stagedRoot, "守る署名済みの一式が無く、イメージを直接配るため"); err != nil {
		return Placement{}, err
	}
	written, err := Seed(srcDir, dstDir)
	return Placement{Mode: PlaceSeeded, Written: written}, err
}

// StagedVersionNotRaisedMsg は held のうち、イメージの版が配布中の版から
// 上がっていないときのログの見出しです（StagedVersionNotRaised）。
const StagedVersionNotRaisedMsg = "イメージの配布物は配布中と同じ版のまま中身が違うため、置き場に置きました。署名済みの版を配り続けます（配るには版を上げて作り直します）"

// StagedAwaitingSignatureMsg は held のときのログの見出しです。
const StagedAwaitingSignatureMsg = "イメージの配布物を署名待ちとして置きました。署名済みの版を配り続けます（署名して api を再起動すると入れ替わります）"

// stagedSlot は署名待ちの置き場の名前です。版が区切り文字などを含む場合は
// 置き場の外を指さないよう固定の名前にします。
func stagedSlot(version string) string {
	v := strings.TrimSpace(version)
	if v == "" || v == "." || v == ".." || strings.ContainsAny(v, `/\`) {
		return "unversioned"
	}
	return v
}

// differingFiles は、イメージの配布物のうち dstDir の同名ファイルと中身が違うもの
// （無いものを含む）を返します。
func differingFiles(srcDir, dstDir string) ([]string, error) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return nil, fmt.Errorf("agentdist: read %s: %w", srcDir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		// 守ると決めた名前を「違う」と数えると、**署名待ちの置き場が毎回
		// 作られ、入れ替えが永久に起きません。** 判定は Seed と揃えます。
		ok, err := satisfied(filepath.Join(srcDir, e.Name()), filepath.Join(dstDir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("agentdist: compare %s: %w", e.Name(), err)
		}
		if !ok {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// servedSetIntact は、dir の release.json が正しく署名され、載っている配布物が
// すべて揃って一致しているとき、その版と true を返します。
//
// **提示する版との一致は見ません。** 守るかどうかを決める時点では提示する版が
// まだ決まっていない（守るならこの版を提示する）からです。
func servedSetIntact(dir string) (string, bool) {
	st := checkDir(dir, "")
	ok := st.ReadError == "" && st.ManifestPresent && st.SignatureValid &&
		st.ManifestVersion != "" && st.Artifacts > 0 &&
		len(st.Missing) == 0 && len(st.Mismatched) == 0
	return st.ManifestVersion, ok
}

// signedForThisImage は、stagedDir の一式が version として正しく署名されていて、
// **中身がこのイメージの配布物と同じ**ときだけ true です。
//
// 中身の照合を省くと、別のイメージのために署名された一式を、このイメージの版として
// 配ることになります（提示する版と配る中身がずれる —— Seed が防いでいた形）。
func signedForThisImage(srcDir, stagedDir, version string) (bool, error) {
	if !checkDir(stagedDir, version).Deliverable() {
		return false, nil
	}
	differ, err := differingFiles(srcDir, stagedDir)
	if err != nil {
		return false, err
	}
	return len(differ) == 0, nil
}

// readyToPromote は、署名済みであることに加えて**入れ替えても配れる**ことまで見ます。
//
// ★**署名済みだけでは足りません。** promote は「配布中の方が強い」名前を飛ばす一方、
// `release.json` と `.sig` は置き場のものを入れます。置き場の一覧が**飛ばした本体**の
// ダイジェストを載せていると、入れ替えた瞬間に配布中の一式が一致しなくなり、
// **人が再署名するまで全端末の更新が止まります。**
//
// 実測 (2026-10-27、この検査を入れる前):
//
//	promote 後 → Deliverable=false
//	           mismatched=[edr-agent-linux-amd64-ebpf]
//	           written=[edr-agent-linux-arm64 release.json release.json.sig]
//
// いまは held の段で配布中のバイトを置き場へ写すので（carryPreserved）、新しく
// 署名された置き場はこの状態になりません。**ここで止めるのは、この変更より前に
// 署名された置き場**（弱い複製に署名したもの）です。止めれば held へ落ち、置き場が
// 配布中のバイトで作り直されて、再署名のあとに綺麗に入れ替わります。
func readyToPromote(srcDir, stagedDir, dstDir, version string) (bool, error) {
	ok, err := signedForThisImage(srcDir, stagedDir, version)
	if err != nil || !ok {
		return false, err
	}
	kept, err := preservedOnPromote(stagedDir, dstDir)
	if err != nil {
		return false, err
	}
	if len(kept) > 0 {
		slog.Warn("署名済みの置き場を入れ替えません（入れ替えると配れなくなります）",
			"staged_dir", stagedDir, "preserved", kept,
			"why", "配布中の方が強いので本体は置き換えられませんが、置き場の一覧はその本体のダイジェストを載せていません",
			"next", "置き場を配布中のバイトで作り直すので、再署名してください")
		return false, nil
	}
	return true, nil
}

// preservedOnPromote は、いま入れ替えると**本体を飛ばすのに一覧だけが入る**名前を返します。
// 中身が同じものは飛ばしても害がないので数えません（書く必要が無いだけ）。
func preservedOnPromote(stagedDir, dstDir string) ([]string, error) {
	entries, err := os.ReadDir(stagedDir)
	if err != nil {
		return nil, fmt.Errorf("agentdist: read %s: %w", stagedDir, err)
	}
	var kept []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		staged, served := filepath.Join(stagedDir, e.Name()), filepath.Join(dstDir, e.Name())
		same, err := sameContent(staged, served)
		if err != nil {
			return nil, fmt.Errorf("agentdist: compare %s: %w", e.Name(), err)
		}
		if same {
			continue
		}
		if keepsDestination(staged, served) {
			kept = append(kept, e.Name())
		}
	}
	return kept, nil
}

// warnUnlistedPreserved は、守った名前が配布中の一覧に載っていないときに警告します。
//
// ★**なぜ要るか。** `agent-ebpf.yml` は強制版をリポジトリの `downloads/` に
// commit するだけで、**配布ディレクトリには届きません**（CI からの直送は #920 で
// 廃止。同じ package の `ci_deploy_test.go` が禁じています）。実機へ入れるのは
// 人の手で、そのとき**再署名はされません**。だから「配布中の一覧には
// 無いのに、ディスクには在る」が普通に起きます。その名前をこちらが守ると、
// `differingFiles` は「違わない」と数え、Place は in_sync を返して置き場を消します。
// 一覧に無い本体は update-check が提示しないので、**その variant の端末は更新を
// 受け取れないまま、どの指標も異常を出しません**（マニフェスト検査は「載っているのに
// 無い」しか見ません）。
//
// **落としません。** 配れている一式は壊れていないので、起動を止める理由がありません。
// 直すのは再署名で、それは人の作業です。
func warnUnlistedPreserved(srcDir, dstDir string) {
	// #nosec G304 -- dstDir は起動時に決まる配布ディレクトリ、ファイル名は定数。
	raw, err := os.ReadFile(filepath.Join(dstDir, updater.ReleaseManifestName))
	if err != nil {
		return // 一覧が無い状態は別の仕組みが報告します
	}
	var m updater.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return
	}
	listed := make(map[string]bool, len(m.Artifacts))
	for _, a := range m.Artifacts {
		listed[a.Filename] = true
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return
	}
	var unlisted []string
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".sha256") {
			continue
		}
		if listed[e.Name()] {
			continue
		}
		if keepsDestination(filepath.Join(srcDir, e.Name()), filepath.Join(dstDir, e.Name())) {
			unlisted = append(unlisted, e.Name())
		}
	}
	if len(unlisted) == 0 {
		return
	}
	slog.Warn("配布中の防御版が、配布中の一覧に載っていません。この variant の端末は更新を受け取れません",
		"files", unlisted, "manifest_version", m.Version,
		"why", "agent-ebpf.yml は downloads/ に commit しますが再署名はしません",
		"hint", "配布ディレクトリで releasegen を回して署名し直してください（docs/ops/リリース署名手順.md）")
}

// carryPreserved は、**守ると決めた名前**（イメージの複製で上書きしない名前）を、
// イメージの弱い複製ではなく**配布中のバイト**で署名待ちの置き場へ写します。
// 写したファイル名を返します。
//
// ★**これが無いと、署名する人は「配らない中身」に署名します。** Seed は置き場に
// イメージの複製を置くので、一覧は弱い方のダイジェストを載せます。しかし promote は
// 配布中の強い本体を残すので、入れ替えた瞬間に一致しなくなります（readyToPromote の
// 実測）。置き場に配布中のバイトを置けば、署名されるのは**実際に配り続ける中身**です。
//
// `.sha256` は keepsDestination が本体に従わせるので、同じ判定でそのまま写ります。
func carryPreserved(servedDir, srcDir, stagedDir string) ([]string, error) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return nil, fmt.Errorf("agentdist: read %s: %w", srcDir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		served := filepath.Join(servedDir, name)
		if !keepsDestination(filepath.Join(srcDir, name), served) {
			continue
		}
		staged := filepath.Join(stagedDir, name)
		same, err := sameContent(served, staged)
		if err != nil {
			return out, fmt.Errorf("agentdist: carry preserved %s: %w", name, err)
		}
		if same {
			continue
		}
		if err := copyFile(served, staged); err != nil {
			return out, fmt.Errorf("agentdist: carry preserved %s: %w", name, err)
		}
		out = append(out, name)
	}
	return out, nil
}

// promote は stagedDir の一式を dstDir へ入れ替えます。
//
// **順序に意味があります。** 配布物 → release.json → release.json.sig の順に、
// 1 ファイルずつ rename で置き換えます（copyFile）。途中の一瞬に取得した端末は
// 新旧の混ざった組を見ますが、**端末は署名とダイジェストを検証するので、混ざった組は
// 受け入れずに次の確認で取り直します**（P1-9: サーバを信じない）。逆に、半端な
// 組が「署名済み」として通る順序はありません。
func promote(stagedDir, dstDir string) ([]string, error) {
	entries, err := os.ReadDir(stagedDir)
	if err != nil {
		return nil, fmt.Errorf("agentdist: promote: %w", err)
	}
	last := []string{updater.ReleaseManifestName, updater.ReleaseManifestSigName}
	isLast := func(n string) bool { return n == last[0] || n == last[1] }

	var written []string
	put := func(name string) error {
		ok, err := satisfied(filepath.Join(stagedDir, name), filepath.Join(dstDir, name))
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if err := copyFile(filepath.Join(stagedDir, name), filepath.Join(dstDir, name)); err != nil {
			return fmt.Errorf("agentdist: promote %s: %w", name, err)
		}
		written = append(written, name)
		return nil
	}
	for _, e := range entries {
		if e.IsDir() || isLast(e.Name()) {
			continue
		}
		if err := put(e.Name()); err != nil {
			return written, err
		}
	}
	for _, n := range last {
		if err := put(n); err != nil {
			return written, err
		}
	}
	return written, nil
}

// clearOtherSlots は、keep 以外の署名待ちの置き場を消します。署名待ちは常に
// 「いま動いているイメージ」の 1 組だけです。前のイメージの置き場が残ると、
// どれに署名すればよいかが分からなくなります。
func clearOtherSlots(stagedRoot, keep string) error {
	entries, err := os.ReadDir(stagedRoot)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("agentdist: read %s: %w", stagedRoot, err)
	}
	for _, e := range entries {
		if e.Name() == keep {
			continue
		}
		if err := os.RemoveAll(filepath.Join(stagedRoot, e.Name())); err != nil {
			return fmt.Errorf("agentdist: remove stale staged %s: %w", e.Name(), err)
		}
	}
	return nil
}

// removeStaged は署名待ちの置き場を丸ごと消します。
//
// **消せなかったことは呼び出し側へ返します。** 残った置き場は「署名待ち」として
// 画面と指標に出続けるので、黙って続けると、片付いたはずの署名待ちが鳴り続ける
// 理由を誰も辿れません。
func removeStaged(stagedRoot, why string) error {
	if _, err := os.Stat(stagedRoot); os.IsNotExist(err) {
		return nil
	}
	if err := os.RemoveAll(stagedRoot); err != nil {
		return fmt.Errorf("agentdist: remove %s: %w", stagedRoot, err)
	}
	slog.Info("署名待ちの置き場を片付けました", "dir", stagedRoot, "reason", why)
	return nil
}

// carryOver は、配布中の一覧に載っているのに**イメージが作らない**配布物
// （別ワークフローが置く `-prevention` / `-esf` など）を、署名待ちの置き場へ写します。
// 写したファイル名を返します。
//
// **写さないと、その variant の端末が更新を受け取れなくなります。** 署名する人は
// 置き場を releasegen で一覧にするので、置き場に無いものは新しい一覧に載りません。
// 入れ替えたあと、配布ディレクトリにバイナリは残っているのに一覧には無い ——
// 端末は「署名済みマニフェストに … variant=prevention 向けの agent がありません」で
// 更新を見送ります。以前の手順は配布ディレクトリそのものを一覧にしていたので、
// この取りこぼしは起きませんでした。
func carryOver(servedDir, srcDir, stagedDir string) ([]string, error) {
	// #nosec G304 -- servedDir は起動時に決まる配布ディレクトリ、ファイル名は定数。
	raw, err := os.ReadFile(filepath.Join(servedDir, updater.ReleaseManifestName))
	if err != nil {
		return nil, fmt.Errorf("agentdist: carry over: %w", err)
	}
	var m updater.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("agentdist: carry over: %w", err)
	}
	baked, err := os.ReadDir(srcDir)
	if err != nil {
		return nil, fmt.Errorf("agentdist: carry over: %w", err)
	}
	inImage := make(map[string]bool, len(baked))
	for _, e := range baked {
		inImage[e.Name()] = true
	}
	// 写す対象: 一覧に載っていて（名前は命名規則に合うものに限る —— 配布
	// ディレクトリの外を指せない形）、イメージが作らないもの。イメージが作る
	// ものはイメージが正。
	var carry []string
	for _, a := range m.Artifacts {
		if _, ok := updater.ParseReleaseFilename(a.Filename); ok && !inImage[a.Filename] {
			carry = append(carry, a.Filename)
		}
	}
	var out []string
	for _, name := range carry {
		src, dst := filepath.Join(servedDir, name), filepath.Join(stagedDir, name)
		same, err := sameContent(src, dst)
		if err != nil {
			return out, fmt.Errorf("agentdist: carry over %s: %w", name, err)
		}
		if same {
			continue
		}
		if err := copyFile(src, dst); err != nil {
			return out, fmt.Errorf("agentdist: carry over %s: %w", name, err)
		}
		out = append(out, name)
	}
	return out, nil
}
