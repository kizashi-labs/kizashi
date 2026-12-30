// Package cliargs は、フラグとして解釈されなかった引数を拒む。
//
// ## なぜ要るか
//
// Go の flag は、最初のフラグでない引数で解釈をやめ、残りを flag.Args() に
// 置いて**何も言わない**。edr-agent / edr-watchdog はその残りを一度も見て
// いなかったので、知らないサブコマンドを渡されると、**それを無視して
// エージェント（ウォッチドッグ）として起動した。**
//
// 2026-10-05、RHEL の検証端末で 1.4.24 の実体に
// `install-binary --help`（1.4.24 には無いサブコマンド）を渡したところ、
// エージェントとして起動を始め、既に動いているエージェントのロックに
// 当たって止まった。ロックが無ければ、2 つ目のエージェントが同じ ID で
// 送り始めていた。サブコマンドを足すたびに、古い実体で同じことが起きる。
//
// **新しいサブコマンドを古い実体が知らないのは避けられない。避けられるのは、
// 知らないものを黙って通すこと。** ここで止めれば、今後足すサブコマンドを
// この版以降の実体に渡しても、起動ではなく誤りになる。
package cliargs

import (
	"fmt"
	"strings"
)

// Reject は、フラグとして解釈されずに残った引数があれば誤りを返す。
// prog は名乗り（edr-agent など）、subcommands はこの実体が知っている
// サブコマンド（案内に出すだけ。分岐は呼び出し側が先に済ませている）。
func Reject(prog string, rest []string, subcommands ...string) error {
	if len(rest) == 0 {
		return nil
	}
	known := "ありません"
	if len(subcommands) > 0 {
		known = strings.Join(subcommands, ", ")
	}
	return fmt.Errorf("%s: 不明な引数です: %q。起動しません"+
		"（この実体が知っているサブコマンド: %s。フラグは %s --help で確認してください）",
		prog, rest, known, prog)
}
