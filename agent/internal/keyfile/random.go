package keyfile

import (
	"crypto/rand"
	"fmt"
	"os"
)

// LoadOrCreateRandom returns the n-byte secret at path, creating it from
// crypto/rand the first time.
//
// **なぜ「導出」ではなく「乱数」なのか。**
//
// 退避バッファの鍵は `SHA256("edr-agent-buffer-key-v1:" + agentID)` で導出して
// いました。コメントは「保存時のデータを守る」と書いていましたが、**材料の
// agent ID は秘密ではありません**:
//
//	同じディスクの config.toml に平文（0640。Windows では ACL 継承）
//	コンソールの端末一覧に表示される
//	取り込み口 9091 は平文なので、経路上でも見える
//
// つまり**鍵が公開情報から再現できました**。ディスクを持ち去られる・バックアップが
// 漏れる、という想定に対して暗号化がほとんど何も足していません。
//
// ここは乱数にして、`WriteAtomic` の保護（Unix 0600 / Windows は SYSTEM と
// Administrators だけの DACL、継承なし）に預けます。
//
// **これは「保存時のデータを完全に守る」ものではありません。** 鍵は同じ端末に
// 置くしかなく（エージェントが人手を介さず読む必要がある）、ディスクごと持って
// いかれれば鍵も一緒です。上がるのは**攻撃者に要求される水準**だけです ——
// 「コンソールで端末 ID を見れば復号できる」から「0600／SYSTEM 専用のファイルを
// 読める必要がある」へ。本当の意味での保存時保護には OS の鍵保管
// （DPAPI・Keychain・TPM）が要り、それは別の変更です。
func LoadOrCreateRandom(path string, n int) ([]byte, error) {
	if n <= 0 {
		return nil, fmt.Errorf("鍵の長さは正の値にしてください（%d）", n)
	}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(b) != n {
			// **作り直しません。** 作り直すと、その鍵で暗号化済みの退避データが
			// まとめて読めなくなります（未送信のテレメトリが消える）。
			return nil, fmt.Errorf("%s の鍵が %d バイトです（%d バイトのはず）。"+
				"壊れている可能性があるので、作り直さずに報告します", path, len(b), n)
		}
		// 既にあるものは、広すぎる権限を絞ってから返します。
		if auditErr := Audit(path); auditErr != nil {
			return b, auditErr
		}
		return b, nil
	case !os.IsNotExist(err):
		return nil, err
	}
	key := make([]byte, n)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("鍵を作れません: %w", err)
	}
	if err := WriteAtomic(path, key); err != nil {
		return nil, fmt.Errorf("鍵を書けません（%s）: %w", path, err)
	}
	return key, nil
}
