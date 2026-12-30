package main

import (
	"os"
	"strings"
	"testing"
)

// 読み込んだ側のプロセスの実体（ProcessImagePath）が、収集器で埋まり、送信の proto に
// 載ること。どちらか 1 行が欠けると、サーバの image_load の Image は従来どおり名前だけに
// なり、`Image|startswith` で読み込み側を除外するルール（Potential Mpclient.DLL Sideloading
// など）は正規の Defender でも鳴り続ける —— 試験は緑のまま、端末では何も変わらない。
// 集約ループには差し込む継ぎ目が無いので構造で確かめる（parent_wiring_test.go と同じ作法）。
func TestImageLoadCarriesLoaderImagePath(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	src := stripComments(string(b))
	i := strings.Index(src, "ImageLoad: &v1.ImageLoadEvent{")
	if i < 0 {
		t.Fatal("ImageLoadEvent の proto 変換が見つかりません")
	}
	conv := src[i:]
	if j := strings.Index(conv, "}"); j > 0 {
		conv = conv[:j]
	}
	if !strings.Contains(conv, "ProcessImagePath: il.ProcessImagePath") {
		t.Error("ImageLoadEvent の proto 変換で ProcessImagePath を載せていません")
	}

	w, err := os.ReadFile("../../internal/platform/windows/imageload_etw.go")
	if err != nil {
		t.Fatalf("read imageload_etw.go: %v", err)
	}
	wsrc := stripComments(string(w))
	if !strings.Contains(wsrc, "collector.FillLoaderImage(&evt,") {
		t.Error("Windows の image_load 収集器が FillLoaderImage で読み込み側の実体を埋めていません")
	}
	// PID の使い回し対策（#2096 の Codex の指摘）: 聞いた実体も覚えた実体も、
	// 開始時刻で確かめてから渡すこと。素で渡すと別人の実体が Image に入る。
	for _, want := range []string{
		"collector.LoaderCandidate(direct, directStart, evt.Timestamp)",
		"collector.LoaderCandidate(cached, cachedStart, evt.Timestamp)",
	} {
		if !strings.Contains(wsrc, want) {
			t.Errorf("開始時刻の確かめが外れています: %s が見つかりません", want)
		}
	}
	if strings.Contains(wsrc, "filepath_base(pidToName(evt.PID))") {
		t.Error("読み込み側の実体を名前だけにして捨てる形が残っています")
	}
}
