//go:build windows

package installbinary

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// renameWait は、置き換え先が使用中のあいだ待つ上限。
//
// **サービスが Stopped になっても、実体のファイルがすぐ放されるとは限らない。**
// ウォッチドッグは子のエージェントを止めてから終わるが、プロセスの後始末
// （イメージのマップ解除）は SCM の状態遷移より後になることがあり、その間の
// MoveFileEx(REPLACE_EXISTING) は ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION
// で落ちる。Defender が入れたばかりの写しを走査している間も同じ。
var renameWait = 15 * time.Second

// renameFile は os.Rename を、置き換え先（または元）が使用中のあいだだけ
// 待ち直す。それ以外の失敗はすぐ返す。待っても放されなければ失敗を返し、
// 呼び出し側が元に戻す。
func renameFile(oldpath, newpath string) error {
	deadline := time.Now().Add(renameWait)
	for {
		err := os.Rename(oldpath, newpath)
		if err == nil || !inUse(err) {
			return err
		}
		if time.Now().After(deadline) {
			// サービスを止めても放されないのは、サービスの外で同じ実体が
			// 動いているとき（ウォッチドッグが先に落ちて孤児になったエージェント）。
			return fmt.Errorf("%s が %s 待っても使われたままです。サービスの外で動いている"+
				"エージェントがいないか確認してください（tasklist /fi \"imagename eq %s\"）: %w",
				newpath, renameWait, filepath.Base(newpath), err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func inUse(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}
