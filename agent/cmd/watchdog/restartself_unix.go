//go:build !windows

package main

// restartself_unix.go — 据えた新しい実体へ、自分を張り替える。
//
// `syscall.Exec` を使う。**PID が変わらない**のが要点で、これが効くところが
// 3 つある:
//
//  1. systemd の `Type=simple` は ExecStart のプロセスを MAINPID として持つ。
//     再起動を挟まないので、サービスの状態は Running のまま連続する
//     （`Restart=on-failure` も `StartLimitBurst` も消費しない）。
//  2. エージェントは env で渡されたウォッチドッグの PID の生存を監視して
//     `watchdog_missing` を上げる（internal/tamper/monitor.go）。PID が変わる
//     入れ替え方は、**更新のたびに偽の改ざん警報を作る。**
//  3. PID ファイルの中身が正しいまま残る。
//
// exec が失敗した場合、**このプロセスは古い実体のまま生きている**。
// 呼び出し側がファイルを巻き戻して監督を続けられる —— この形を選んだ理由が
// そこにある（selfupdate.go の冒頭）。

import (
	"os"
	"syscall"
)

// selfUpdateSupported は自己更新を行える環境かを答える。
func selfUpdateSupported() (bool, string) {
	return true, ""
}

// restartSelf は path の実体で自分を置き換える。成功した場合、この関数は
// **返らない**（プロセスイメージごと入れ替わる）。
//
// ★ **path は呼び出し側から渡す。`os.Executable()` を使ってはいけない。**
// 据えるときに走っている実体は `.bak` へ改名して退かしており、`/proc/self/exe`
// は inode を追うので**その瞬間から退避先を指す**。ここで自分で解決すると、
// たった今退かした古い実体をもう一度起動することになる（2026-09-09、検証端末で
// 32 秒周期の永久ループとして実測）。
func restartSelf(path string) error {
	// argv[0] は据えた絶対パスにする。相対パスのまま渡すと、作業ディレクトリが
	// 変わっている場合に自分の名前を見失う。
	argv := append([]string{path}, os.Args[1:]...)
	return syscall.Exec(path, argv, os.Environ())
}
