package main

import (
	"os"
	"regexp"
	"testing"
)

// **退避バッファに書く鍵が、再び agent ID からの導出に戻らないこと。**
//
// 導出していた間、鍵は `SHA256("edr-agent-buffer-key-v1:" + agentID)` でした。
// agent ID は同じディスクの config.toml に平文（0640、Windows では ACL 継承）、
// コンソールの端末一覧にも出て、取り込み口 9091 は平文。**公開情報から
// 鍵を再現できた**ので、「保存時のデータを守る」はほぼ成立していませんでした。
//
// deriveBufferKey は残しますが、**復号の後退先専用**です（旧世代が書いた
// segment を読むため）。書く側に戻っていないことをここで留めます。
func TestBufferWriteKeyIsNotDerivedFromTheAgentID(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	text := string(src)

	// 書く側の鍵は keyfile から来ること。
	if !regexp.MustCompile(`bufKey, err := keyfile\.LoadOrCreateRandom\(`).MatchString(text) {
		t.Fatal("bufKey が keyfile.LoadOrCreateRandom から来ていません")
	}

	// 導出値が書き込みに渡されていないこと。渡す先は legacy の引数だけ。
	if regexp.MustCompile(`bufKey\s*:?=\s*deriveBufferKey\(`).MatchString(text) {
		t.Fatal("書く側の鍵が deriveBufferKey に戻っています")
	}

	// 後退先は残っていること。**これを消すと、更新した端末の未送信データが
	// 読めなくなり、ReadBatch はエラーを返さず空を返し続けます**
	// —— 退避が永久に詰まって、無言で何も送られなくなります。
	if !regexp.MustCompile(`legacyBufKey\s*:=\s*deriveBufferKey\(`).MatchString(text) {
		t.Fatal("復号の後退先がありません")
	}
	if !regexp.MustCompile(`NewEncryptedRingBufferWithLegacy\(`).MatchString(text) {
		t.Fatal("後退先を渡すコンストラクタを使っていません")
	}
}
