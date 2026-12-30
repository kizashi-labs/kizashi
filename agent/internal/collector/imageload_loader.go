package collector

import (
	"strings"
	"time"
)

// FillLoaderImage は image_load イベントに「読み込んだ側のプロセス」の実体パスと名前を入れる。
//
// direct はいまプロセスに聞いた実体（QueryFullProcessImageName）、cached はプロセス開始時に
// 覚えた実体（pidcache。すでに終わったプロセスでも引ける）。**フルパス（区切りを含む）だけを
// 実体として受ける** —— 名前だけの値を ProcessImagePath に入れると、サーバの Sigma は
// それを Image として読み、`Image|startswith: C:\…` の除外がまた空振りする。
//
// ─── なぜ要るか ──────────────────────────────────────────────
//
// 以前はフルパスを引いておきながら `filepath_base` で名前だけにして捨てていた。サーバは
// image_load の Image を process_name から `\MpCmdRun.exe` と組み立てるしかなく、
// SigmaHQ の「Potential Mpclient.DLL Sideloading」（除外は `Image|startswith:
// C:\ProgramData\Microsoft\Windows Defender\Platform\` など）は、**正規の Defender でも
// 毎回鳴った**（検証 EC2、7 日で 45 件。2026-11-24）。
//
// ProcessName は従来どおり名前（空なら実体から取る）。どちらも引けなければ空のまま
// （「不明」。誤った実体は全消費者を汚す）。
func FillLoaderImage(evt *ImageLoadEvent, direct, cached string) {
	if evt == nil {
		return
	}
	path := ""
	switch {
	case isFullPath(direct):
		path = direct
	case isFullPath(cached):
		path = cached
	}
	if evt.ProcessImagePath == "" {
		evt.ProcessImagePath = path
	}
	if evt.ProcessName == "" {
		name := path
		if name == "" {
			name = direct
		}
		evt.ProcessName = baseName(name)
	}
}

// LoaderCandidate は、PID から引いた実体が「その読み込みをしたプロセス」のものと言えるときだけ
// path を返す。言えなければ ""（＝不明）。
//
// ★**PID は使い回される。** 署名の検証を待つ間に読み込んだ側が終わり、同じ PID で別の
// プロセスが始まっていると、PID から引いた実体は別人のものになる。それを Image に入れると、
// 別人の「信頼できる場所」で除外が効いてしまう（読み込み側の除外を持つ image_load ルールが
// 黙る。PR #2096 の Codex の指摘）。名前だけを入れていた頃より害が大きい。
//
// だから**開始時刻が分かり、かつ観測した時刻（loadedBy）より前に始まっていた**ときだけ
// 受ける。開始時刻が分からない（ゼロ）ものは受けない。loadedBy は ETW の callback の時刻で、
// 実際の読み込みより少し後なので、「元のプロセスが callback までの間に終わり、その間に
// 同じ PID で始まった」ものは通りうる（callback の遅れの分だけ。検証の待ちの分は防ぐ）。
func LoaderCandidate(path string, started, loadedBy time.Time) string {
	if path == "" || started.IsZero() || loadedBy.IsZero() || started.After(loadedBy) {
		return ""
	}
	return path
}

func isFullPath(p string) bool {
	return p != "" && strings.ContainsAny(p, `\/`)
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}
