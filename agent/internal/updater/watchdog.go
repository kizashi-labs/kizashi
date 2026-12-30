package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/wdupdate"
)

// ─── ウォッチドッグの自動更新（取得と staging 側） ─────────────────────
//
// エージェントの更新は「エージェントが取ってきて、ウォッチドッグが据える」
// 形で動いている。**ウォッチドッグ自身は、その経路に一度も乗っていなかった。**
// `Apply` は `Find("agent", …)` 固定で、署名済みマニフェストに
// `edr-watchdog-*` が載っていて署名対象にもなっているのに、引く実装が無い。
//
// 帰結として、PR #1076（入れ替えの EXDEV 修正）は**自分自身を配れない**。
// 直したはずの入れ替え処理は、手作業かインストーラでウォッチドッグを入れ替えた
// 端末にしか届かない。
//
// ここにあるのは**取得と検証と staging だけ**である。据えるのはウォッチドッグ
// 自身（cmd/watchdog の selfupdate.go）。理由は
// `docs/design/ウォッチドッグ自動更新_誰が入れ替えるか.md` の §4 にある ——
// **壊れたときに壊れたことを見ている者が残るのは、その形だけ**だった。
//
// 両者が共有する名前（環境変数・印・ダイジェスト）は internal/wdupdate にある。
// **ウォッチドッグに net/http を持ち込まないため**に分けてある（理由はあちらの
// パッケージコメント）。
//
// ★ 要否の判定に版を使わない。`cmd/watchdog` には `version` シンボルが無く、
// `agent/Makefile` の `-X main.version` は**リンカに黙って捨てられている**。
// 出荷しているウォッチドッグは版を持たない。代わりに、署名済みマニフェストの
// `sha256` とディスク上の実体のダイジェストを比べる。比べる値は既に署名されて
// いるので、判定のために新しい信頼の前提を増やさない。

// StageWatchdogUpdate は、署名済みマニフェストが指すウォッチドッグと
// currentPath の中身が違うときだけ、新しい実体を staging して印を書く。
//
// 返り値の bool は「据えるべきものを置いたか」。false で error が nil なら、
// **既に一致している**か、**段階配布でこの端末はまだ対象外**（＝いまは何も
// することが無い）。
//
// 据え付けは行わない。行えない —— 据える対象は、このプロセスを起動している
// 親である。
func (u *Updater) StageWatchdogUpdate(ctx context.Context, currentPath string) (bool, error) {
	if currentPath == "" {
		return false, fmt.Errorf("ウォッチドッグの場所が分かりません")
	}

	// 1. 今ディスクにある実体のダイジェスト。ここが取れないなら比較できない
	//    ので、**推測で更新しない**（「読めない」を「古い」と読み替えると、
	//    権限の問題が毎時のダウンロードに化ける）。
	currentDigest, err := wdupdate.FileSHA256(currentPath)
	if err != nil {
		return false, fmt.Errorf("ウォッチドッグのダイジェストを取れません (%s): %w", currentPath, err)
	}

	// 2. 署名を先に確定させる。ここを通らない限り何も落とさない。
	manifest, err := u.fetchSignedManifest(ctx)
	if err != nil {
		return false, fmt.Errorf("更新を中止しました（真正性を確認できません）: %w", err)
	}

	// 2.5. **版が下がっていないこと。** エージェント側 (Apply) と同じ判断をここでも通す。
	//      ウォッチドッグ自身には版が無いので、突き合わせるのは**エージェントの版**である
	//      （両者は同じリリースから出る）。
	//
	//      ここを抜かすと、**この対策の目的が半分残らない。** 再生された古い正規署名済み
	//      マニフェストは、エージェントには拒否されるのに、**root / SYSTEM で常駐する
	//      ウォッチドッグは古い実体へ巻き戻せる** —— 判断がダイジェストの不一致だけだと、
	//      「違う＝新しい」と読んでしまう。
	if err := checkNotADowngrade(manifest, u.currentVersion, time.Now()); err != nil {
		return false, err
	}

	// 3. ウォッチドッグに variant は無い（防御コードを持たないので 1 本で足りる。
	//    サーバの download ハンドラも variant 付きの要求に素の watchdog を返す）。
	want, ok := manifest.Find("watchdog", runtime.GOOS, runtime.GOARCH, "")
	if !ok {
		return false, fmt.Errorf("署名済みマニフェストに %s/%s 向けの watchdog がありません",
			runtime.GOOS, runtime.GOARCH)
	}
	wantDigest := strings.ToLower(strings.TrimPrefix(want.SHA256, "sha256:"))

	// 4. **一致していれば何もしない。** これが通常経路。
	if strings.EqualFold(currentDigest, wantDigest) {
		return false, nil
	}

	// 4.5. **いまこの端末が受け取ってよい版か。** エージェントの更新は
	//      update-check が段階配布を通すが、ウォッチドッグはここを通さないと
	//      全台へ同時に入れ替わる（rollout.go）。違うと分かった後に聞くのは、
	//      一致している通常経路で毎時サーバを叩かないため。
	allowed, err := u.rolloutAllows(ctx, manifest.Version)
	if err != nil {
		return false, fmt.Errorf("ウォッチドッグの更新を見送りました（段階配布を確かめられません）: %w", err)
	}
	if !allowed {
		return false, nil
	}

	// 5. 同じ相手を何度も置き直さない。据え付けが失敗する環境では
	//    「毎時ダウンロードして置いて、据えられずに終わる」を無限に続ける。
	//    数える鍵は版ではなくダイジェスト（ウォッチドッグに版が無いため）。
	if attemptsExhaustedIn(wdupdate.AttemptsPath(u.dataDir), wantDigest) {
		return false, fmt.Errorf("ウォッチドッグの更新を中止しました: 同じ版 (sha256:%s) の据え付けを %d 回試しましたが、"+
			"実体が入れ替わっていません（ウォッチドッグのログを確認してください）",
			shortDigest(wantDigest), maxApplyAttempts)
	}

	stagedPath := filepath.Join(u.dataDir, wdupdate.StagedName())
	url := fmt.Sprintf("%s/api/v1/agents/download?platform=%s&arch=%s&binary=watchdog",
		u.serverURL, runtime.GOOS, runtime.GOARCH)

	// 6. 落として、**署名済みマニフェストの値**と突き合わせる。
	//    エージェントと同じ関数を通す（門を 2 か所に書かない）。
	if err := u.downloadVerified(ctx, url, want, stagedPath); err != nil {
		return false, err
	}

	marker := wdupdate.Marker{
		NewBinary: stagedPath,
		SHA256:    wantDigest,
		Version:   manifest.Version,
		StagedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	b, err := json.Marshal(marker)
	if err != nil {
		return false, fmt.Errorf("ウォッチドッグ更新の印を作れません: %w", err)
	}
	if err := os.WriteFile(wdupdate.MarkerPath(u.dataDir), b, 0o644); err != nil {
		return false, fmt.Errorf("ウォッチドッグ更新の印を書けません: %w", err)
	}

	recordAttemptIn(wdupdate.AttemptsPath(u.dataDir), wantDigest)
	return true, nil
}

func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}
