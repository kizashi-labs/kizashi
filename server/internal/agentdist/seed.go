// Package agentdist seeds the served download directory from the binaries baked into
// this image.
//
// **配布ディレクトリがイメージの中にあると、署名運用が成立しません。**
//
// エージェントの自動更新は、署名付きの `release.json` / `release.json.sig` を
// 起点に真正性を検証します（サーバを信じない設計 —— P1-9）。署名はオフラインの
// 鍵で付けるので、**署名の成果物は配布ディレクトリに置くしかありません。**
// ところが配布ディレクトリは api イメージに焼き込まれていたので、次に
// `deploy.sh api` を回した瞬間に `.sig` が消えます。署名しても、次のデプロイで
// 自動更新がまた 404 で止まる —— **回しようのない運用**でした。
//
// そこで配布ディレクトリはホスト側の永続パスを bind-mount し、イメージが焼いた
// バイナリはマウントに隠されない `/opt/edr/dist` に置いて、起動時にここから
// 配ります。
//
// 検証環境の実測 (2026-08-31): 同じ配布物が 4 か所にあり、どれも正本では
// ありませんでした。
//
//	<repo>/downloads/          deploy.sh と CI が書く。git 追跡
//	host:/srv/downloads        CI が scp。Caddy へ docker cp（コンテナ内・消える）
//	api イメージ内 /downloads  Dockerfile が焼く（再ビルドで消える）
//	.env の AGENT_LATEST_*     deploy.sh が別ビルドの値で上書き
//
// ci.yml は「no volume mount exists, so docker cp is required」と書いており、
// 消えることは既知のうえで回避されていました。
package agentdist

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
)

// BakedDir is where the image keeps its own copy of the distributables. It is
// deliberately outside the served directory so a bind mount cannot hide it.
const BakedDir = "/opt/edr/dist"

// Seed copies every file in srcDir into dstDir, overwriting when the contents
// differ.
//
// **dstDir にある「イメージが作っていないファイル」には触れません。** そこには
// 署名済みマニフェスト (`release.json` / `.sig`) や、別ワークフローが配る防御版
// (`-prevention` / `-esf`) が置かれます。掃除のつもりで消すと、署名を消して
// 自動更新を止めることになります。
//
// 逆に、イメージが作るファイル名については**イメージ側を正とします。** api は
// 自分のビルド版を「最新版」として提示するので、配るバイナリが別ビルドのままだと
// 「提示した版」と「実際に配る中身」がずれます —— それがまさに更新を壊す形です。
//
// **api の起動時は Place から呼ばれます。** 配れている署名済みの一式があるときは
// Place が配布ディレクトリではなく署名待ちの置き場（StagedDirName）を dstDir に
// 渡すので、「イメージが正」はその置き場の中での話になります。配布ディレクトリへ
// 直接書くのは、守る一式が無いときだけです。
//
// srcDir が無い場合は何もしません（配布物を持たないイメージ、開発時のローカル実行）。
//
// **書き換えたファイル名を返します** (#1246)。署名は人がオフラインで付けるので、
// イメージを入れ替えて起動すると、ここで書き換えた配布物は前の署名と必ず
// 食い違います。起動直後の観測がそれを「配布物が一致しません」とだけ言うと、
// 運用者は誰かが壊したのかと探しに行きます。原因はこの展開で、やることは
// 再署名だけ —— それを名指しするために、何を書き換えたかを呼び出し側へ渡します
// （ReportDeliverability）。
func Seed(srcDir, dstDir string) ([]string, error) {
	entries, err := os.ReadDir(srcDir)
	if os.IsNotExist(err) {
		slog.Debug("配布物の焼き込みがありません。配布ディレクトリはそのまま使います",
			"src", srcDir)
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("agentdist: read %s: %w", srcDir, err)
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, fmt.Errorf("agentdist: mkdir %s: %w", dstDir, err)
	}

	var written []string
	kept := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		src := filepath.Join(srcDir, e.Name())
		dst := filepath.Join(dstDir, e.Name())

		// **中身が同じときだけでなく、配っている方が強いときも書きません。**
		// イメージは `-ebpf` の名前に通常版の複製を置くので、素直に上書きすると
		// 別経路が配った LSM 強制版が毎回の起動で消えます（preserve.go）。
		ok, err := satisfied(src, dst)
		if err != nil {
			return written, fmt.Errorf("agentdist: compare %s: %w", e.Name(), err)
		}
		if ok {
			kept++
			continue
		}
		if err := copyFile(src, dst); err != nil {
			return written, fmt.Errorf("agentdist: copy %s: %w", e.Name(), err)
		}
		written = append(written, e.Name())
	}

	slog.Info("配布物をイメージから配布ディレクトリへ展開しました",
		"src", srcDir, "dst", dstDir, "copied", len(written), "unchanged", kept)
	return written, nil
}

// sameContent reports whether both files exist with identical bytes. A missing
// destination is "not the same" (it must be written).
func sameContent(a, b string) (bool, error) {
	ha, err := hashOf(a)
	if err != nil {
		return false, err
	}
	hb, err := hashOf(b)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return bytes.Equal(ha, hb), nil
}

func hashOf(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// copyFile writes via a temporary file and renames, so a reader never observes a
// half-written binary. **配布中のバイナリを直接書き換えると、その瞬間に取得した
// 端末が壊れたバイナリを掴みます。**
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	st, err := in.Stat()
	if err != nil {
		return err
	}

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, st.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Windows では上書き rename が失敗するので先に消します（サーバは Linux ですが、
	// テストは開発機でも走ります）。
	_ = os.Remove(dst)
	return os.Rename(tmp, dst)
}
