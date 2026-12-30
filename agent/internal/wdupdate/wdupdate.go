// Package wdupdate holds the handshake between the agent and the watchdog for
// updating the watchdog itself: the env var that says "I can be updated", the
// marker file the agent writes, and the digest helper both sides use.
//
// ## なぜ internal/updater と分けてあるのか
//
// **ウォッチドッグに net/http を持ち込まないため。**
//
// 最初はこれらを `internal/updater` に置いた。動きはするが、ウォッチドッグが
// updater を import した瞬間に `net/http`・`crypto/tls`・JSON デコーダ一式が
// 一緒に入り、**バイナリが 2.9MB から 4.5MB になった**。ウォッチドッグは
// 意図的に薄い監督者で、gRPC も HTTP も持たない —— 所見を送れないので
// スプールに書いてエージェントに送らせている (internal/tamper/spool.go) のは、
// まさにその方針の帰結である。共有の定数のために HTTP クライアントを
// 常駐プロセスへ入れるのは、同じ天秤で明らかに割に合わない。
//
// ここには**両者が同じ名前を見るために必要なものだけ**を置く。取得と検証
// （＝ HTTP と署名検証）は internal/updater に残る。
package wdupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

const (
	// PathEnv は、ウォッチドッグが自分の実行ファイルの場所を子のエージェントへ
	// 渡す環境変数。
	//
	// **これが無い＝更新を staging しない**、という形にしてある。据える実装を
	// 持たない古いウォッチドッグは、この変数を渡さない。つまりエージェントは
	// 「据えられる相手がいるときだけ置く」ことになり、**据える者がいないのに
	// 置かれたバイナリ**（誰も消さず、毎時ダウンロードし直す残骸）が生まれない。
	//
	// PID (tamper.WatchdogPIDEnv) と同じ渡し方にしてある。エージェントに
	// PID ファイルやプロセス表を探させると、ウォッチドッグがフラグで変えられる
	// パスに結合し、しかも間違えたことが静かに起きる。
	PathEnv = "EDR_WATCHDOG_PATH"

	// VersionEnv は、ウォッチドッグが自分の版を子のエージェントへ渡す環境変数。
	//
	// **空でありうる。** `-X main.version` が効いていない実体が出回っていたし、
	// 版を渡さない古いウォッチドッグもある。だから更新の要否は版ではなく
	// ダイジェストで決める（この値は人間とサーバ表示のためだけにある）。
	VersionEnv = "EDR_WATCHDOG_VERSION"

	// PendingMarker は staging 完了を知らせる印。
	//
	// **エージェント側の `.update-pending` とは必ず別名にする。** 同じにすると
	// cmd/watchdog の checkAndApplyUpdate がウォッチドッグのバイナリを
	// エージェントの位置へ据えて、端末からエージェントが消える。
	PendingMarker = ".watchdog-update-pending"

	// FailedMarker は、据え付けに失敗したウォッチドッグが残す記録。
	//
	// エージェントが拾い、**サーバへ報告してから消す**
	// (internal/updater/watchdog_report.go)。送れなければ残るので、
	// ネットワークが落ちている端末でも失敗の事実は失われない。
	FailedMarker = ".watchdog-update-failed"

	// AttemptsFile は同じ相手を何度置き直したかの記録。
	AttemptsFile = ".watchdog-update-attempts"
)

// StagedName は staging 先のファイル名。
func StagedName() string {
	if runtime.GOOS == "windows" {
		return "edr-watchdog.new.exe"
	}
	return "edr-watchdog.new"
}

// Marker は PendingMarker の中身。
//
// SHA256 を入れてあるのは、**据える側がもう一度確かめられるようにする**ため。
// 取得したのはエージェント、据えるのはウォッチドッグで、その間ファイルは
// ディスク上に置かれたまま別プロセスの起動をまたぐ。取得時に検証したことは、
// 据える瞬間の中身を保証しない。
type Marker struct {
	NewBinary string `json:"new_binary"`
	SHA256    string `json:"sha256"`
	Version   string `json:"version"`
	StagedAt  string `json:"staged_at"`
}

// MarkerPath / FailedPath / AttemptsPath は印の置き場。
func MarkerPath(dataDir string) string   { return filepath.Join(dataDir, PendingMarker) }
func FailedPath(dataDir string) string   { return filepath.Join(dataDir, FailedMarker) }
func AttemptsPath(dataDir string) string { return filepath.Join(dataDir, AttemptsFile) }

// ReadMarker は印を読む。**印が無いことは失敗ではない**ので (nil, nil) を返す
// （通常はこちらの経路しか通らない）。
func ReadMarker(dataDir string) (*Marker, error) {
	b, err := os.ReadFile(MarkerPath(dataDir)) // #nosec G304 -- dataDir 内の固定名
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m Marker
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("ウォッチドッグ更新の印を解釈できません: %w", err)
	}
	if m.NewBinary == "" || m.SHA256 == "" {
		return nil, fmt.Errorf("ウォッチドッグ更新の印に new_binary / sha256 がありません")
	}
	return &m, nil
}

// Clear は**据え終わったとき**に呼ぶ。印・staging・試行回数をすべて片付ける。
// 次の更新は 1 回目から数え直してよい。
func Clear(dataDir, stagedPath string) {
	ClearStaged(dataDir, stagedPath)
	_ = os.Remove(AttemptsPath(dataDir))
}

// ClearStaged は**据えられなかったとき**に呼ぶ。印と staging だけを片付け、
// **試行回数は残す**。
//
// ★ ここを Clear と同じにすると、3 回の歯止めが永久に効かない。据え付けに
// 失敗するたびに回数が 0 に戻るので、エージェントは毎時ダウンロードして置き直し、
// ウォッチドッグは毎回同じ所で転ぶ —— **歯止めが防ごうとしている状態そのもの**を
// 作る。実際、否定試験（起動しない実体を配る）を組む段でこれに気づいた。
func ClearStaged(dataDir, stagedPath string) {
	_ = os.Remove(MarkerPath(dataDir))
	if stagedPath != "" {
		_ = os.Remove(stagedPath)
	}
}

// FileSHA256 は path のダイジェストを 16 進小文字で返す。
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- 呼び出し側が渡す実行ファイルのパス
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
