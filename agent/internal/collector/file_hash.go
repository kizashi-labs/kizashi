package collector

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	// MaxFileEventHashSize を超えるファイルは、作成・変更のイベントに
	// ハッシュを付けない。
	MaxFileEventHashSize = 50 << 20
	// MaxExecHashSize を超える実行ファイルは、プロセスのイベントにハッシュを
	// 付けない。
	MaxExecHashSize = 128 << 20
	// HashWholeFile は大きさで断らない。隔離した検体の同定に使う。
	HashWholeFile = 0
)

var (
	ErrHashTooLarge   = errors.New("大きすぎるのでハッシュを計算しません")
	ErrHashNotFile    = errors.New("通常のファイルではないのでハッシュを計算しません")
	ErrHashStillGrown = errors.New("計算中に書き足されたのでハッシュを付けません")
)

// HashOpenFile は f の中身すべての MD5 / SHA1 / SHA256 を返す。
//
// limit を超えるファイルは、先頭だけを計算せずに断る。途中までの値は、見た目は
// 普通のハッシュなのに、どの IOC にも、本物の検体の値にも一致しない。空なら
// 「取れなかった」と分かる。
func HashOpenFile(f *os.File, limit int64) (FileHashes, error) {
	fi, err := f.Stat()
	if err != nil {
		return FileHashes{}, err
	}
	if fi.Mode()&(os.ModeDir|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
		return FileHashes{}, ErrHashNotFile // /dev/zero は読み終わらない
	}
	over := ErrHashTooLarge
	if limit == HashWholeFile {
		// 書き足され続けるファイルを、いつまでも追いかけない。
		limit, over = fi.Size(), ErrHashStillGrown
	}
	if fi.Size() > limit {
		return FileHashes{}, over
	}
	h1, h2, h3 := md5.New(), sha1.New(), sha256.New()
	n, err := io.Copy(io.MultiWriter(h1, h2, h3), io.LimitReader(f, limit+1))
	if err != nil {
		return FileHashes{}, err
	}
	if n > limit {
		return FileHashes{}, over
	}
	return FileHashes{
		MD5:    fmt.Sprintf("%x", h1.Sum(nil)),
		SHA1:   fmt.Sprintf("%x", h2.Sum(nil)),
		SHA256: fmt.Sprintf("%x", h3.Sum(nil)),
	}, nil
}
