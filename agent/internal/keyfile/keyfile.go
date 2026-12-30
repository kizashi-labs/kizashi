// Package keyfile writes and checks the agent's private key (the mTLS client
// key, agent.key) so that nobody but the agent's own principals can read it.
//
// # なぜ要るのか
//
// 鍵は 0600 で書いてきたが、**Windows では 0600 が効かない**（Go の Chmod は
// 読み取り専用属性しか触らない）。書かれた鍵はディレクトリの ACL を継承する。
// 絞っていたのはインストーラ（Install-EDRAgent.ps1 / install.ps1）がデータ
// フォルダに付ける ACL だけで、インストーラを通らない置き場所（手で作った
// C:\edr-certs、`--enroll` で指した別のディレクトリ）では鍵を BUILTIN\Users が
// 読めた（2026-09-29、検証端末 ENDPOINT-01・ENDPOINT-02 で実測。C:\ の ACL を継承）。
//
// ここでは置き場所の ACL に頼らず、鍵ファイル自身に保護された DACL（継承なし、
// SYSTEM と Administrators だけにフルコントロール）を付ける。一時ファイルを
// **作る時点で**その DACL を渡すので、鍵の中身が書かれたファイルが一瞬でも
// 広い ACL を持つことはない。Linux・macOS はこれまでどおり 0600。
//
// 鍵を書く経路はすべてここを通す: 登録（enrollment.LoadOrCreateKey。起動時の
// 自動登録と `edr-agent --enroll` の両方）と、証明書の更新
// （transport.GRPCClient.RenewCertificate が PKCS#8 で書き直す）。
//
// REST の秘密値（agent.token、agentauth.Save / SaveFile）も持っていれば端末に
// なりすませるので、同じくここで書き、起動時に Audit する。
package keyfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// keySDDL is the DACL every key file gets on Windows: protected (P, so nothing
// is inherited from the directory), full control for SYSTEM (SY) and
// Administrators (BA) only. The same ACL install.ps1 puts on the data folder.
// It lives here, not in keyfile_windows.go, so its test runs on every OS.
const keySDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// WriteAtomic writes a private key to path: into a temporary file in path's
// directory that is created owner-only (createPrivate, per OS), synced, then
// renamed over path. Readers see either the old key or the whole new one, and
// the new key is never readable by anyone else, not even before the rename.
func WriteAtomic(path string, data []byte) error {
	tmp, err := createPrivate(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// Audit checks the key already at path. When others can read it, it narrows
// the DACL on Windows if this process may (elevated, as the service always
// is) and logs that it did; see auditOS for why the platforms differ. It
// returns an error when the key could not be checked, or is broad and was left
// as it is. A missing file is not an error: the agent has not enrolled yet,
// and the key it then writes goes through WriteAtomic.
func Audit(path string) error {
	if path == "" {
		return nil
	}
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("秘密鍵のアクセス権を確かめられません: %w", err)
	}
	return auditOS(path, fi)
}
