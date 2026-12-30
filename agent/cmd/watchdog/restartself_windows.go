//go:build windows

package main

// restartself_windows.go — Windows で自分を起こし直してもらう。
//
// ## Unix と同じ手が使えない
//
//   - `syscall.Exec` が無い。プロセスイメージの張り替えという操作自体が無い。
//   - **サービスとして登録されているのはウォッチドッグ本体**である
//     （install.ps1 の `New-Service -Name EDRWatchdog`）。自分でプロセスを
//     起こすと SCM の管理外に出るので、起こし直しは SCM に頼むしかない。
//
// ## 実測して決めた（2026-09-09、Windows 11 Pro / 使い捨てサービスで 4 件）
//
//	① 既定 (FAILURE_ACTIONS_ON_NONCRASH_FAILURES=FALSE) では、サービスが自分で
//	   エラー終了を申告しても**復旧アクションは走らない**。STOPPED のまま。
//	② フラグを TRUE にすると**走る**。設定した 5 秒後に起こし直された。
//	③ **走っているサービス自身がそのフラグを立てられる**（LocalSystem は
//	   SERVICE_CHANGE_CONFIG を持つ）。立てた直後の同じ実行のエラー終了から
//	   復旧が走った。→ **インストーラを配り直さなくても既存端末に届く。**
//	④ **実行中の .exe は改名できる**（削除はできない）。改名して退かし、その
//	   場所へ新しい実体を置き、エラー終了を申告したら、SCM が**新しい実体**で
//	   起こし直した（ログの build 識別子と sha256 が入れ替わったことで確認）。
//
// つまり Windows の形はこうなる:
//
//	起動時にフラグを確かめて立てる → 据える（改名 → 設置）→ エラー終了を申告
//	→ SCM が復旧アクションで新しい実体を起こす
//
// ## PID は変わる（Unix との違い）
//
// exec ではなく新しいプロセスなので PID は変わる。エージェントは道連れに停止する
// （Execute が cancel を呼ぶ）ので、**古い PID を握ったエージェントは残らない**
// —— `watchdog_missing` の偽警報は出ない。

import (
	"fmt"
)

// selfUpdateSupported は自己更新を行える環境かを答える。
func selfUpdateSupported() (bool, string) {
	return true, ""
}

// restartSelf は SCM に「エラー終了」を申告し、復旧アクションで起こし直して
// もらう。**プロセスはこの後すぐ終わる**ので、呼び出し側は監督を畳んで返る。
//
// path は据えた場所。Windows では SCM が ImagePath から起動するので使わないが、
// 引数の形は Unix と揃えてある（あちらは exec 先として必ず要る）。
//
// ★ **起こし直してもらえないと分かっているときは、自分から終わらない。**
// 対話実行や、復旧フラグを立てられなかった場合がそれで、そこで終了すると
// **ウォッチドッグもエージェントも居ない端末**が残る。呼び出し側は
// バイナリを巻き戻して監督を続ける。
func restartSelf(path string) error {
	if !runningAsService.Load() {
		return fmt.Errorf("サービスとして動いていないため、SCM に起こし直してもらえません（対話実行）")
	}
	if !restartConfigVerified.Load() {
		return fmt.Errorf("SCM の復旧設定（非クラッシュ失敗での再起動）を確認できていません。" +
			"このまま終了すると起こし直してもらえないため中止します")
	}
	requestServiceRestart()
	return nil
}
