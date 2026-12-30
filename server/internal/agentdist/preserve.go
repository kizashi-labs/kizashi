package agentdist

import (
	"debug/buildinfo"
	"log/slog"
	"os"
	"strings"

	"github.com/edr-platform/server/internal/updater"
)

// 同じ名前に、中身の違う 2 つの経路が書き込みます。
//
//	server/Dockerfile        `-tags ebpf`（テレメトリのみ）を焼き、**同じものを
//	                         `-ebpf` 付きの名前にも cp する**
//	scripts/release/         `-tags "ebpf prevention"`（LSM 強制あり）を焼いて
//	  build-forced.sh        配る一式に入れる（2026-12-15 まではワークフロー
//	                         agent-ebpf.yml が焼いて downloads/ に commit していた）
//
// 名前が重なるのは `edr-agent-linux-amd64-ebpf` **1 つだけ**です（実測
// 2026-10-27: イメージが作る 13 名 ∩ ワークフローが置く 6 名）。
//
// Seed は「イメージが作る名前はイメージを正とする」ので、**api を起動するたびに
// 強制版が通常版の複製で上書きされていました。** `-prevention` と `-esf` は
// イメージが作らないので守られており、`-ebpf` だけが漏れていました。しかも
// Dockerfile は最後に `.sha256` を焼き直すため、上書き後も整合が取れてしまい、
// ハッシュ照合では気づけません。
//
// 名前で守ると、`cp` が消えた日に守りも消えます。**中身で決めます** ——
// buildinfo は `-s -w` で焼いても残り、どのタグで建てたかを記録しています:
//
//	downloads/edr-agent-linux-amd64-ebpf     build -tags=ebpf,prevention
//	dist-1.4.26/edr-agent-linux-amd64-ebpf   build -tags=ebpf
//
// keepsDestination は、配布ディレクトリに在るものがイメージの焼いたものより
// **強い**（防御が入っている）とき true を返します。版が落ちているときは守らず、
// 何を失ったかを名指しで警告します —— 提示する版と配る中身がずれる方が、
// 更新を壊すからです。
//
// **error を返しません。** どの失敗にも「守らない（従来どおりイメージを正とする）」か
// 「守る（防御版を残し、理由を警告に出す）」の答えが決まっていて、呼び出し側に
// 判断を委ねる失敗がありません。以前は (bool, error) で、error は常に nil でした。
func keepsDestination(srcPath, dstPath string) bool {
	// 添えもののハッシュは本体に従います。本体を守ったのに .sha256 を
	// 書き換えると、**守った中身が「一致しません」と報告されます。**
	if base, ok := strings.CutSuffix(srcPath, ".sha256"); ok {
		dstBase, ok2 := strings.CutSuffix(dstPath, ".sha256")
		if !ok2 {
			return false
		}
		return keepsDestination(base, dstBase)
	}

	if _, err := os.Stat(dstPath); err != nil {
		return false // 無いものは守れません
	}

	src, srcOK := readBuild(srcPath)
	dst, dstOK := readBuild(dstPath)
	if !srcOK || !dstOK {
		return false // Go のバイナリでないか読めない。従来どおり
	}
	if !dst.enforcing || src.enforcing {
		return false // 守る理由がありません
	}

	// ここから先は「配っている方が強い」。版だけが問題です。
	if dst.version == "" || src.version == "" {
		slog.Warn("配布中の防御版を残します（版が読めないため比較できません）",
			"file", dstPath, "dst_tags", dst.tags, "src_tags", src.tags)
		return true
	}
	newer, err := updater.IsNewerVersion(dst.version, src.version)
	if err != nil {
		slog.Warn("配布中の防御版を残します（版を比較できません）",
			"file", dstPath, "dst_version", dst.version, "src_version", src.version, "err", err)
		return true
	}
	if newer {
		// イメージの方が新しい。**守ると、提示する版と配る中身がずれます。**
		slog.Warn("配布中の防御版が版落ちのため、イメージの通常版で置き換えます。"+
			"この名前を要求する端末は LSM 強制を失います",
			"file", dstPath, "held_version", dst.version, "image_version", src.version,
			"held_tags", dst.tags, "image_tags", src.tags,
			"hint", "scripts/release.sh prepare でこの版の一式を組み直し（強制版も焼き直します）、再署名してください")
		return false
	}
	slog.Info("配布中の防御版を残します（イメージの複製で上書きしません）",
		"file", dstPath, "version", dst.version, "tags", dst.tags)
	return true
}

type buildFacts struct {
	tags      string
	version   string
	enforcing bool
}

// readBuild は焼いたときのタグと版を読みます。**`-s -w` で削っても残ります**
// （buildinfo はシンボルではなくデータ区画にあります。実測で確認済み）。
func readBuild(path string) (buildFacts, bool) {
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		return buildFacts{}, false
	}
	var f buildFacts
	for _, s := range bi.Settings {
		switch s.Key {
		case "-tags":
			f.tags = s.Value
		case "-ldflags":
			f.version = versionFromLdflags(s.Value)
		}
	}
	for _, t := range strings.Split(f.tags, ",") {
		if strings.TrimSpace(t) == "prevention" {
			f.enforcing = true
		}
	}
	return f, true
}

// versionFromLdflags は `-X main.version=1.4.26` から版を取り出します。
func versionFromLdflags(ldflags string) string {
	for _, tok := range strings.Fields(ldflags) {
		tok = strings.Trim(tok, `"'`)
		if v, ok := strings.CutPrefix(tok, "-X"); ok {
			v = strings.TrimPrefix(strings.TrimSpace(v), "main.version=")
			if v != "" && !strings.HasPrefix(v, "-") && !strings.Contains(v, "=") {
				return strings.Trim(v, `"'`)
			}
		}
		if v, ok := strings.CutPrefix(tok, "main.version="); ok {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

// satisfied は「この名前について、dst を書き換えなくてよい」ことを返します。
// 中身が同じときと、dst の方が強い（防御が入っている）ときです。
func satisfied(srcPath, dstPath string) (bool, error) {
	same, err := sameContent(srcPath, dstPath)
	if err != nil {
		return false, err
	}
	if same {
		return true, nil
	}
	return keepsDestination(srcPath, dstPath), nil
}
