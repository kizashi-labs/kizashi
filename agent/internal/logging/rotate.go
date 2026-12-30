// Package logging provides the agent's log file writer.
//
// **`max_size_mb` と `max_backups` は、設定ファイルにも既定値にも生成される
// テンプレートにもあるのに、ログを書く側が一度も読んでいませんでした。**
// ロガーは os.OpenFile を O_APPEND で開いた素のファイルハンドルで、
// ローテーションは実装されていませんでした。
//
// 設定を書いた運用者から見ると、これは「設定済みで効いている機能」に見えます
// —— 生成されるテンプレートが `max_size_mb = 100` と書いているからです。
// **書く側と読む側が食い違い、例外は上がらず、設定ファイルは正しく見えます。**
//
// 検証端末 WIN-ENDPOINT-01 の実測 (2026-08-31): agent.log は 28.1 MB。
// 端末は数か月動き続けるので、上限はありません。
package logging

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// RotatingFile is an io.Writer that caps the log file at maxSize bytes and keeps
// maxBackups rotated copies (agent.log.1 … agent.log.N, 1 = most recent).
//
// **依存は増やしません。** agent の go.mod は意図的に小さく保たれており
// (#891 で GPLv3 依存を外したところです)、この程度は内製します。
type RotatingFile struct {
	mu         sync.Mutex
	path       string
	maxSize    int64
	maxBackups int

	f    *os.File
	size int64
}

// Defaults mirror config.Default()'s LoggingConfig so a zero/negative value in
// the config file lands somewhere sane instead of disabling the cap.
const (
	DefaultMaxSizeMB  = 50
	DefaultMaxBackups = 3
)

// NewRotatingFile opens path for appending, creating parent directories.
//
// maxSizeMB/maxBackups of zero or less fall back to the defaults: **上限なしには
// しません。** 「0 は無制限」という解釈は、設定を書き損じた端末を静かに
// 元の状態へ戻してしまいます。
func NewRotatingFile(path string, maxSizeMB, maxBackups int) (*RotatingFile, error) {
	if maxSizeMB <= 0 {
		maxSizeMB = DefaultMaxSizeMB
	}
	if maxBackups <= 0 {
		maxBackups = DefaultMaxBackups
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	r := &RotatingFile{
		path:       path,
		maxSize:    int64(maxSizeMB) * 1024 * 1024,
		maxBackups: maxBackups,
	}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *RotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	// **既存ファイルのサイズを引き継ぎます。** 再起動のたびに 0 から数え直すと、
	// 頻繁に再起動する端末（まさに監視対象の症状）で上限が効きません。
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.f, r.size = f, st.Size()
	return nil
}

// Write appends p, rotating first when it would cross maxSize.
//
// Errors are returned, but the caller (bestEffortWriter) swallows them by design:
// ログが書けないことでエージェント本体を止めはしません。
func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var rotateErr error
	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	// 1 行が上限を超える場合でも、空ファイルへの回転を繰り返さないよう
	// 「今のファイルが空でないとき」だけ回します。
	if r.size > 0 && r.size+int64(len(p)) > r.maxSize {
		if err := r.rotate(); err != nil {
			// **回せなかったことより、その行が消えることの方が重い。**
			// rotate は失敗しても書き先を開き直しているので、開けていれば
			// そのまま書きます（上限を超えるが、ログは残る）。
			if r.f == nil {
				return 0, err
			}
			rotateErr = err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	if err == nil && rotateErr != nil {
		// 行は書けたが、回転には失敗した——呼び出し側に伝えます。
		return n, rotateErr
	}
	return n, err
}

// rotate closes the current file, shifts the backups down, and reopens.
//
// **閉じてから rename します。** Windows は開いたままのファイルを rename
// できず、ここを間違えると Linux では通って Windows でだけ回らなくなります
// —— CI は Linux なので、その差は永久に緑のまま隠れます。
func (r *RotatingFile) rotate() error {
	if err := r.f.Close(); err != nil {
		return err
	}
	r.f = nil

	// 古い方から詰めます。.N は捨てます。
	oldest := fmt.Sprintf("%s.%d", r.path, r.maxBackups)
	_ = os.Remove(oldest)
	for i := r.maxBackups - 1; i >= 1; i-- {
		from := fmt.Sprintf("%s.%d", r.path, i)
		to := fmt.Sprintf("%s.%d", r.path, i+1)
		if _, err := os.Stat(from); err == nil {
			// 上書き先が残っていると Windows の rename は失敗します。
			_ = os.Remove(to)
			_ = os.Rename(from, to)
		}
	}
	first := r.path + ".1"
	_ = os.Remove(first)
	if err := os.Rename(r.path, first); err != nil {
		// **書き先は取り戻しますが、失敗は握りつぶしません。**
		// ここで nil を返すと「回した」と報告することになり、呼び出し側は
		// 上限が効いていると受け取ります。回復と成功は別のことです。
		if openErr := r.open(); openErr != nil {
			return errors.Join(err, openErr)
		}
		return fmt.Errorf("logging: rotate rename %s: %w", r.path, err)
	}
	r.size = 0
	return r.open()
}

// Close releases the file handle.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
