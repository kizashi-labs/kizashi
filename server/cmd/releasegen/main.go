// Command releasegen builds and signs the agent release manifest.
//
// エージェントの自動更新は長らく「バイナリを落として SHA-256 を照合する」だけ
// だった。その期待値はバイナリと同じサーバから同じ経路で配られるので、証明できる
// のは「転送中に壊れていないこと」だけで、「誰が作ったか」ではない。配布サーバを
// 取られた攻撃者は両方を差し替えられ、その先には SYSTEM / root で常駐する
// プロセスがある（台帳 P1-9）。
//
// このコマンドは downloads/ を走査して release.json を組み、ベンダ秘密鍵で
// デタッチ署名を付ける。エージェントは署名を検証してからでないと更新しない。
//
// ★ **licensegen / bundlegen と同じ秘密鍵・同じ運用。** 秘密鍵はオフラインで
// 保管し、リポジトリにも CI のシークレットにも置かないこと。ビルド環境に秘密鍵が
// あると、ビルド環境の侵害がそのまま正規署名の偽造になり、この仕組みの意味が消える。
// このコマンドはサーバでは動かさない。
//
// 使い方:
//
//	# 1) 生成機で一覧を作る（--priv 無し。署名は付かない）
//	go run ./cmd/releasegen --dir ../downloads --version 1.4.2 --notes "2026-08 定例"
//
//	# 2) release.json を鍵のある機械へ運ぶ
//
//	# 3) 鍵のある機械で署名だけ付ける
//	go run ./cmd/releasegen --sign ../downloads --priv priv.enc.pem --by "<名前>"   # パスフレーズを端末で尋ねる
//
//	# 4) できた release.json.sig を配布元へ戻す
//
// 鍵のある機械で一気にやるなら --dir と --priv を同時に渡してもよい。
//
// ★ **鍵はパスフレーズで暗号化した PKCS#8 しか読まず、パスフレーズは端末からしか
// 受け取らない**（internal/signkey）。端末の無い実行（パイプ・CI・セッション）では
// 署名できない。これは不具合ではなく、この修正の目的そのもの —— 署名は
// リリースごとに利用者が立ち会って行う。
//
// ★ **配布ディレクトリはリポジトリの downloads/ ではない。** サーバが配るのは
// docker-compose.yml の ${EDR_DOWNLOAD_DIR_HOST:-/srv/downloads}（コンテナ内
// /downloads = AGENT_BIN_DIR）。間違えてもこのコマンドは成功し、配布には何も
// 影響しない —— 実際に一度踏んでいる。GET /api/v1/admin/agent-distribution の
// dir で確かめてから走らせること（docs/ops/リリース署名手順.md の手順 0）。
//
// # ロールバック（降格許可）
//
// 端末は既定で**版の降格を拒否する**。署名は「我々が作ったもの」しか言わないので、
// 過去に正規署名された一式を再生されると既知の脆弱性を持つ版へ戻せてしまうため
// （台帳 P1-9 残1）。悪い版を配ってしまって遠隔で戻したいときは、戻す先の版に
// 降格許可を付けて署名し直す:
//
//	go run ./cmd/releasegen --dir "$DIST" --version 1.4.12 \
//	    --allow-downgrade --downgrade-window 72h --notes "1.4.13 の不具合により巻き戻し"
//
// 許可は署名対象なので攻撃者には付けられず、**過去のマニフェストには存在しない**
// ので再生攻撃は落ちる。許可そのものの再生は期限で有限の窓に閉じ込める ——
// 窓は短いほどよい。巻き戻しが行き渡ったら、降格許可の付かない通常のマニフェスト
// に戻すこと（窓が開いたままの状態を放置しない）。
package main

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/signkey"
	"github.com/edr-platform/server/internal/updater"
)

func main() {
	var (
		dir      = flag.String("dir", "", "配布ディレクトリ（downloads/）を走査して release.json を作る")
		version  = flag.String("version", "", "この配布の版（--dir と併用、必須）")
		notes    = flag.String("notes", "", "運用者向けのメモ")
		privPath = flag.String("priv", "", "暗号化した署名鍵 priv.enc.pem（パスフレーズは端末で尋ねます。平文の鍵は読みません）")
		signDir  = flag.String("sign", "", "既にある release.json に署名だけ付ける（--priv と併用）")
		checkDir = flag.String("check", "", "配布ディレクトリが端末に配れるか（署名・中身・版）を検査する（--version と併用。配れなければ終了コード 1）")
		// 配布中の一覧と突き合わせる（--check と併用）。同じ版番号で中身が違えば
		// 終了コード 5 で断る（sameversion.go）。
		currentDir = flag.String("current", "", "配布中のディレクトリ。--check と併用し、同じ版番号で中身の違う一覧を断る（終了コード 5）")
		// 出どころ（provenance.go）。notes の末尾に 1 行で入り、署名の対象になる。
		commit  = flag.String("commit", "", "組んだコミットの 40 桁の SHA（--dir と併用。--built-by と組で渡す）")
		builtBy = flag.String("built-by", "", "組んだ主体の名乗り（--dir と併用。--commit と組で渡す）")

		// ─── ロールバック（降格許可）─────────────────────────────────
		//
		// 端末は既定で版の降格を拒否する（台帳 P1-9 残1）。悪い版を配ってしまった
		// ときに遠隔で戻すには、**戻す先の版のマニフェストに降格許可を付けて署名
		// し直す**。許可はこの一覧の中身なので署名の対象で、攻撃者には付けられない。
		//
		// 期限は必須。**期限のない降格許可は、一度出したら永久に再生可能な鍵になる**
		// ので、端末側が受け付けない。
		allowDowngrade = flag.Bool("allow-downgrade", false,
			"この版への降格を端末に許可する（ロールバック時のみ。--downgrade-window と併用）")
		downgradeWindow = flag.Duration("downgrade-window", 14*24*time.Hour,
			"降格許可の有効期間（--allow-downgrade と併用）")
		// **2026-09-28 から付ける運用です**（全端末が signed_by を知る版に
		// なったことを測って有効化した。docs/ops/リリース署名手順.md）。
		// ★**署名時は必須にしました**（requireSigner）。文書に「必ず付けて」と
		// 書いても、付け忘れた署名は通ってしまい、**後から誰が署名したか
		// 分からない一覧が 1 件残ります**。
		//
		// 既にある空欄はそのまま許容します（読み取り側の `fault()` は
		// `SignedBy` を見ない。`TestAnEmptySignerIsStillDeliverable` が固定）。signed_by を知らない古いエージェントは
		// 付けた一覧を読めない（DisallowUnknownFields）点は今も同じです。
		signedBy = flag.String("by", "",
			"署名者の名前。一覧に記録され、署名の対象になります（署名時は必須）")

		// ─── サーバのイメージの一覧（images.json。images.go）───────────
		imagesSignDir  = flag.String("images-sign", "", "docker.yml が作った images.json に署名する（--priv・--by と併用）")
		imagesCheckDir = flag.String("images-check", "", "images.json と .sig を updater と同じ規則で検査する（--version と併用）")
	)
	flag.Parse()

	if *imagesCheckDir != "" {
		os.Exit(runImagesCheck(os.Stdout, *imagesCheckDir, *version))
	}
	if *imagesSignDir != "" {
		if *privPath == "" {
			fmt.Fprintln(os.Stderr, "--images-sign には --priv が要ります")
			os.Exit(2)
		}
		if err := requireSigner(*signedBy); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(2)
		}
		// 鍵を読む（パスフレーズを尋ねる）前に、何に署名するかを出して形を確かめる。
		m, err := readImageManifest(*imagesSignDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		previewImages(os.Stderr, m)
		priv, err := loadPrivateKey(*privPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "署名鍵を読めません: %v\n", err)
			os.Exit(1)
		}
		if err := signImages(*imagesSignDir, m, priv, *signedBy); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		return
	}

	// ─── 配れるかを検査するだけ（何も書かない）───────────────────────
	if *checkDir != "" {
		if *version == "" {
			fmt.Fprintln(os.Stderr, "--check には --version が要ります")
			os.Exit(2)
		}
		rc := runCheckFn(os.Stdout, *checkDir, *version)
		if rc == 0 && *currentDir != "" {
			rc = runSameVersionGuard(os.Stdout, *checkDir, *currentDir, *version)
		}
		os.Exit(rc)
	}

	// ─── 署名だけを別の機械で行う ─────────────────────────────────────
	if *signDir != "" {
		if *privPath == "" {
			fmt.Fprintln(os.Stderr, "--sign には --priv が要ります")
			os.Exit(2)
		}
		// 引数の検査と鍵の読み込みは、何かを書く前に済ませる。端末が無い・
		// 平文の鍵・パスフレーズ違い・--by の付け忘れで止まったときに、
		// release.json だけが書き換わって .sig と組が崩れないように。
		if err := requireSigner(*signedBy); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(2)
		}
		// ★**パスフレーズを尋ねる前に**、何に署名するか（版・件数・組んだコミット）を出す。
		// 鍵を読んだ後に出すと、利用者が見られるのは署名が済んだ後になる（PR #2489 のレビュー）。
		// 一覧は鍵の無い機械で作られるので、取り違えに気づける場所はここしかない。
		previewSign(os.Stderr, *signDir)
		priv, err := loadPrivateKey(*privPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "署名鍵を読めません: %v\n", err)
			os.Exit(1)
		}
		if err := signManifest(*signDir, priv, *signedBy); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		return
	}

	if *dir == "" || *version == "" {
		fmt.Fprintln(os.Stderr, "--dir / --version は必須です（または --sign）")
		flag.Usage()
		os.Exit(2)
	}

	if !*allowDowngrade && *downgradeWindow != 14*24*time.Hour {
		fmt.Fprintln(os.Stderr, "--downgrade-window は --allow-downgrade と併用してください")
		os.Exit(2)
	}
	// ★**--by の検査は何も書かないうちに。** 以前は release.json を書いた後で
	// 検査していたので、--priv を付けて --by を忘れると「新しい release.json と
	// 古い .sig」が残り、全端末が署名検証で更新を見送った。
	if *privPath != "" {
		if err := requireSigner(*signedBy); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(2)
		}
	}

	if (*commit == "") != (*builtBy == "") {
		fmt.Fprintln(os.Stderr, "--commit と --built-by は組で渡してください")
		os.Exit(2)
	}
	notesWithProv := *notes
	if *commit != "" {
		var err error
		notesWithProv, err = updater.AppendBuildProvenance(*notes,
			updater.BuildProvenance{Commit: *commit, BuiltBy: *builtBy})
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(2)
		}
	}

	now := time.Now()
	m, err := updater.BuildReleaseManifest(*dir, *version, notesWithProv, now)
	if err != nil {
		fmt.Fprintf(os.Stderr, "マニフェストを作れません: %v\n", err)
		os.Exit(1)
	}
	if *allowDowngrade {
		if *downgradeWindow <= 0 {
			fmt.Fprintln(os.Stderr, "--downgrade-window は正の値にしてください")
			os.Exit(2)
		}
		until := now.UTC().Add(*downgradeWindow)
		m.AllowDowngrade = true
		m.DowngradeNotAfter = &until
	}
	raw, err := updater.MarshalReleaseManifest(m)
	if err != nil {
		fmt.Fprintf(os.Stderr, "マニフェストを書けません: %v\n", err)
		os.Exit(1)
	}
	// 署名するなら、release.json を書く前に鍵を読む（理由は --sign と同じ）。
	var priv *ecdsa.PrivateKey
	if *privPath != "" {
		// パスフレーズを尋ねる前に、何に署名するかを出す（previewSign と同じ理由）。
		_, _ = fmt.Fprintf(os.Stderr, "署名する一覧: 版 %s（%d 件）%s\n", m.Version, len(m.Artifacts), describeProvenance(m))
		priv, err = loadPrivateKey(*privPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "署名鍵を読めません: %v\n", err)
			os.Exit(1)
		}
	}
	manifestPath := filepath.Join(*dir, updater.ReleaseManifestName)
	if priv == nil {
		// release.json は配布サーバが**認証なしで配る公開物**で、端末側はこれを
		// 公開鍵で検証する。秘密は含まない（含めてはならない）。生成する運用者と
		// サーバのプロセスは別ユーザになりうるので、読める権限（0644、writeTemp）で書く。
		if err := writeFileAtomic(manifestPath, raw); err != nil {
			fmt.Fprintf(os.Stderr, "%s を書けません: %v\n", manifestPath, err)
			os.Exit(1)
		}
		printManifest(manifestPath, m)
		// 未署名で止まった状態は**配布物として完成していない**。「あとで付ければ
		// いい」を通すと署名は実質的に任意になるので、そこは緩めず、次の手順を示す。
		fmt.Println()
		fmt.Println("署名はまだ付いていません（--priv 未指定）。この状態のエージェントは更新できません。")
		fmt.Printf("鍵のある機械で:  releasegen --sign %s --priv priv.enc.pem --by \"<名前>\"\n", *dir)
		return
	}
	// 署名者の記入・整形・署名をメモリ上で済ませてから、2 つを書く。
	out, err := stampAndSign(m, *signedBy, priv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	if err := writeSignedPair(*dir, out.manifest, out.sig); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	out.printSigner()
	printManifest(manifestPath, m)
	fmt.Printf("%s に署名しました\n", filepath.Join(*dir, updater.ReleaseManifestSigName))
}

func printManifest(manifestPath string, m updater.ReleaseManifest) {
	fmt.Printf("%s を書き出しました（%d 件）\n", manifestPath, len(m.Artifacts))
	fmt.Println("  " + describeProvenance(m))
	if m.AllowDowngrade {
		// 降格許可は**普段は付いていないもの**なので、付いたことを黙って流さない。
		fmt.Printf("  ⚠ 降格許可つき: %s まで、端末はこの版への降格を受け入れます\n",
			m.DowngradeNotAfter.Format(time.RFC3339))
	}
	for _, a := range m.Artifacts {
		fmt.Printf("  %-34s %s/%s variant=%q %s\n", a.Filename, a.Platform, a.Arch, a.Variant, a.SHA256[:16]+"…")
	}
}

type signedManifest struct {
	manifest, sig []byte
	// 署名者を書き込んだときだけ埋まる。表示は書き出しが済んでから（printSigner）。
	signedBy string
	signedAt *time.Time
}

// printSigner は記録した署名者を表示します。**writeSignedPair が成功してから**
// 呼ぶこと。先に出すと、書き込みに失敗したのに「記録しました」が残ります。
func (s signedManifest) printSigner() {
	if s.signedAt != nil {
		fmt.Printf("署名者を記録しました: %s（%s）\n", s.signedBy, s.signedAt.Format(time.RFC3339))
	}
}

// stampAndSign は署名者を一覧に入れ、書き出すバイト列とその署名を返します。
// **ファイルには何も書きません。** 失敗しても配布ディレクトリは変わりません。
//
// 署名者は前後の空白を落として記録します（requireSigner が見るのと同じ値）。
func stampAndSign(m updater.ReleaseManifest, by string, priv *ecdsa.PrivateKey) (signedManifest, error) {
	if by = strings.TrimSpace(by); by != "" {
		now := time.Now().UTC()
		m.SignedBy = by
		m.SignedAt = &now
	}
	// **書き出しは生成時と同じ関数で。** ここで別の整形をすると、
	// 生成した一覧と署名した一覧のバイト列が揺れる。
	raw, err := updater.MarshalReleaseManifest(m)
	if err != nil {
		return signedManifest{}, fmt.Errorf("署名者を書き込めません: %w", err)
	}
	// 署名対象は書き出すバイト列そのもの。ここで再整形すると、配るファイルと
	// 署名した内容が食い違って検証が落ちる。
	sig, err := license.SignDetached(priv, raw)
	if err != nil {
		return signedManifest{}, fmt.Errorf("署名に失敗しました: %w", err)
	}
	return signedManifest{manifest: raw, sig: []byte(sig + "\n"), signedBy: m.SignedBy, signedAt: m.SignedAt}, nil
}

// previewSign は署名する一覧の版・件数・出どころを出す。読めなければそう言う
// （止めるのは signManifest の側。ここは見せるだけ）。端末でパスフレーズの
// 問いと同じ流れに出るよう、標準エラーへ書く。
func previewSign(w io.Writer, dir string) {
	m, err := readManifest(dir)
	if err != nil {
		_, _ = fmt.Fprintf(w, "署名する一覧を読めません: %v\n", err)
		return
	}
	_, _ = fmt.Fprintf(w, "署名する一覧: 版 %s（%d 件）%s\n", m.Version, len(m.Artifacts), describeProvenance(m))
	_, _ = fmt.Fprintln(w, "  この SHA が配るつもりの main のコミットか確かめてから、パスフレーズを打ってください。")
}

// signManifest signs dir/release.json in place, writing dir/release.json.sig.
// signManifest は release.json に署名します。
//
// by が空でなければ、**署名する直前に署名者を一覧へ書き込んでから**署名します。
// 誰が署名するかは署名の瞬間にしか分からないので、生成時ではなくここで入れます。
//
// ★**by を付けると release.json のバイト列が変わります。** 配布元へ戻すものが
// `.sig` だけではなく `release.json` と `.sig` の 2 つになります。
//
// ★**by を付けたマニフェストは、古いエージェントが読めません。** 端末側は
// `DisallowUnknownFields` で未知の項目を拒むためです。倒れ方は安全側
// （更新を見送る）ですが、**更新の経路がこれ自身なので、一度拒否させると
// 新しいエージェントを配れなくなります。** 全端末が読める版になったことを
// 測って 2026-09-28 に有効化済み。経緯と、今も残る詰み方は
// docs/ops/リリース署名手順.md の「署名者の記録」。
//
// 鍵は呼び出し側が先に読んで渡します。ここで読むと、署名者を書き込んだ後に
// 鍵の読み込みで失敗したとき「新しい release.json と古い .sig」が残り、
// 全端末が署名検証で更新を見送ります。
func signManifest(dir string, priv *ecdsa.PrivateKey, by string) error {
	manifestPath := filepath.Join(dir, updater.ReleaseManifestName)
	// #nosec G304 -- dir は運用者が渡す配布ディレクトリ、ファイル名は固定。
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("%s を読めません: %w", manifestPath, err)
	}
	var m updater.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("%s を解釈できません: %w", manifestPath, err)
	}
	// 一覧は鍵の無い機械で作られる（サーバ上やコンテナの中）。そこで使った
	// releasegen が古ければ版の確認を通っていないので、署名の直前にもう一度見る。
	// 止めるのは何も書く前（release.json も .sig も変わらない）。
	if err := updater.ValidateReleaseVersion(m.Version); err != nil {
		return err
	}

	var out signedManifest
	if strings.TrimSpace(by) == "" {
		// 署名者を入れないなら、読んだバイト列にそのまま署名する（整形し直さない）。
		sig, err := license.SignDetached(priv, raw)
		if err != nil {
			return fmt.Errorf("署名に失敗しました: %w", err)
		}
		out = signedManifest{manifest: raw, sig: []byte(sig + "\n")}
	} else {
		if out, err = stampAndSign(m, by, priv); err != nil {
			return err
		}
	}
	if err := writeSignedPair(dir, out.manifest, out.sig); err != nil {
		return err
	}
	out.printSigner()
	out.printWhatToCarryBack(dir)
	return nil
}

// printWhatToCarryBack は、配布元へ戻すファイルを名指しします。
//
// ★**`--by` を付けると `release.json` も書き換わります。** 署名者は署名の瞬間に
// しか決まらないので、stampAndSign が `signed_by` / `signed_at` を一覧に入れ、
// **その新しいバイト列**に署名します。したがって戻すのは 2 つです。
//
// 以前ここは `.sig` だけを名指ししていました。**鍵のある機械は配布元と別**
// なので（それがこの仕組みの要点）、運用者はこの行を見て何を運ぶかを決めます。
// 2026-10-28 に実際に `.sig` だけが戻され、署名の検証が落ちました —— 配布
// ディレクトリへ置く前に気づいたので実害はありませんでしたが、**原因は
// 「`release.json.sig` に署名しました」という、この行そのもの**でした。
//
// `--by` 無しのときは一覧を読んだバイト列のまま署名するので、新しいのは
// `.sig` だけです。そのときに 2 つ戻せと言うと、**変わっていないファイルを
// 運ばせる**ことになり、別の取り違えを生みます。分けて言います。
func (s signedManifest) printWhatToCarryBack(dir string) {
	sig := filepath.Join(dir, updater.ReleaseManifestSigName)
	fmt.Printf("%s に署名しました\n", sig)
	if s.signedAt == nil {
		return
	}
	fmt.Printf("★ 配布元へ戻すのは 2 つです（--by が %s を書き換えました）:\n",
		updater.ReleaseManifestName)
	fmt.Printf("    %s\n", filepath.Join(dir, updater.ReleaseManifestName))
	fmt.Printf("    %s\n", sig)
	fmt.Println("  片方だけ戻すと署名の検証に落ち、全端末の自動更新が止まります。")
}

// writeSignedPair は release.json と release.json.sig を書き出します。
//
// ★**2 つのファイルを同時に置き換える方法はありません。** そこで:
//
//  1. 両方を一時ファイルに書き切る。ここまでの失敗（容量不足など）では
//     配布中の 2 つは**どちらも変わらない**
//  2. release.json を rename で置き換える
//  3. 最後に release.json.sig を rename で置き換える
//
// 2 と 3 の間でプロセスが死ぬと「新しい release.json と古い .sig」が残ります。
// これはどちらの順でも避けられません（逆順なら「古い release.json と新しい
// .sig」）。その場合は検証に落ちるので端末は更新を見送り、`agentdist` の判定が
// signature_invalid として拾います。同じコマンドを流し直せば直ります。
//
// **.sig を最後にしているのは、.sig を「署名が完了した印」にするためです。**
// 新しい .sig があれば、それが署名した release.json は必ず先に置かれています。
// 2026-09-24 には .sig の mtime を手がかりに署名の経緯を追ったので、
// この印は崩さないこと。
func writeSignedPair(dir string, manifest, sig []byte) error {
	return writeSignedPairNamed(dir, updater.ReleaseManifestName, updater.ReleaseManifestSigName, manifest, sig)
}

// writeSignedPairNamed は writeSignedPair の名前を選べる形（images.json にも使う）。
func writeSignedPairNamed(dir, manifestName, sigName string, manifest, sig []byte) error {
	manifestPath := filepath.Join(dir, manifestName)
	sigPath := filepath.Join(dir, sigName)

	manifestTmp, err := writeTempFn(dir, manifestName, manifest)
	if err != nil {
		return fmt.Errorf("%s を書けません: %w", manifestPath, err)
	}
	sigTmp, err := writeTempFn(dir, sigName, sig)
	if err != nil {
		// #nosec G703 -- 消すのは直前に writeTemp が --dir の中に作った一時ファイル。
		_ = os.Remove(manifestTmp)
		return fmt.Errorf("%s を書けません: %w", sigPath, err)
	}
	// #nosec G703 -- 出力先はベンダが打った --dir / --sign の引数、ファイル名は固定。
	if err := os.Rename(manifestTmp, manifestPath); err != nil {
		_ = os.Remove(manifestTmp)
		_ = os.Remove(sigTmp)
		return fmt.Errorf("%s を書けません: %w", manifestPath, err)
	}
	// #nosec G703 -- 同上。
	if err := os.Rename(sigTmp, sigPath); err != nil {
		_ = os.Remove(sigTmp)
		return fmt.Errorf("%s を書けません（%s は書き換え済みで、署名と一致しません。"+
			"同じコマンドを流し直してください）: %w", sigPath, manifestPath, err)
	}
	return nil
}

// writeFileAtomic は一時ファイル経由で path を置き換えます。途中で失敗しても
// path は元のままです。
func writeFileAtomic(path string, data []byte) error {
	tmp, err := writeTemp(filepath.Dir(path), filepath.Base(path), data)
	if err != nil {
		return err
	}
	// #nosec G703 -- 出力先はベンダが打った --dir の引数、ファイル名は固定。
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// writeTempFn は writeSignedPair が使う writeTemp です。検査が「2 つ目の一時
// ファイルで失敗した」状態を作るために差し替えます（権限で失敗させる形は、
// root で走る環境では効きません）。
var writeTempFn = writeTemp

// writeTemp は dir に一時ファイルを作って data を書き切り、そのパスを返します。
// rename で置き換えるので、同じディレクトリ（同じファイルシステム）に作ります。
func writeTemp(dir, name string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	// rename の前に中身をディスクへ。これがないと、rename 直後の電源断で
	// ファイルシステムによっては**中身が空の release.json** が残る。
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	// #nosec G302 -- 公開物（release.json と、公開鍵で検証する .sig）。
	// CreateTemp は 0600 で作るので、配布サーバが読めるよう生成時と同じ 0644 にする。
	if err := os.Chmod(tmp, 0o644); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// loadPrivateKey は暗号化された署名鍵を読み、パスフレーズを端末から尋ねます。
//
// ★**平文の鍵は読みません。端末が無ければ署名しません**（internal/signkey）。
// パスフレーズを引数・環境変数・ファイル・パイプで渡す口は作らないこと ——
// それを足した瞬間、この機で動くどのセッションも利用者の立ち会いなしに
// 署名できる状態（2026-09-29 まで実際にそうだった）へ戻ります。
func loadPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	return signkey.Load(path, signkey.Terminal(os.Stdin, os.Stderr))
}

// requireSigner は、署名するのに署名者の名前が渡されていることを確かめます。
//
// **署名はこの仕組みで最も信頼の重い操作なのに、記録が 1 つもありませんでした。**
// 2026-09-24 に「誰も署名していないはずなのに .sig が更新されている」状態が
// 実際に起き、**追跳する手段がありませんでした**。
//
// 文書に「必ず付けて」と書くだけでは、**付け忘れた署名が通ってしまいます**。
// その一覧は後から誰が署名したか分かりません。
//
// **既にある空欄は許容します。** 読み取り側は `SignedBy` を見ないので
// （`agentdist` の `fault()`）、署名し直しを求めても過去に誰が署名したかは
// 結局分かりません。
//
// ★**鍵を読む前に落とします。** 鍵の読み込みはパスフレーズを尿ねるので、
// こっちで落ちると分かっている引数の不足で入力を要求するのは無駄です。
func requireSigner(by string) error {
	if strings.TrimSpace(by) == "" {
		return errors.New("--by が要ります（署名者の名前）。" +
			"空の署名者では、後から誰が署名したか分かりません。" +
			"手順は docs/ops/リリース署名手順.md")
	}
	return nil
}
