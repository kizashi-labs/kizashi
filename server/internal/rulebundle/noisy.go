package rulebundle

import "strings"

// NoisyTag は、同期が「正規のファイルに広く当たると実測で分かった公開ルール」に
// 付ける印。印の付いたルールは端末へ配らない（Select・DropUndistributed）。
//
// 情報用（Informational）との違い: 情報用は**作者の意図として**悪性を意味しない
// （PE の性質・解析妨害の技法）。こちらは悪性を探すつもりで書かれているが、
// 条件が緩く、正規のファイルを区別できない。
//
// ★**名前だけでは決めない。** 取り込み元のファイルと名前の組で決め、同期が
// 印を付ける。運用者が同じ名前で書いたルールには印が付かない（巻き込まない）。
// 印は DB に残る（Upsert は印を消さない）ので、画面でも見える。
const NoisyTag = "noisy"

type noisyImport struct {
	path string // Yara-Rules/rules の上からのパス
	name string
	why  string
}

// noisyImports は印を付ける公開ルール。**足すときは、正規のファイルに当てた
// 件数を why に書くこと**（agent/cmd/yara-corpus で測る）。推測で足さない。
//
// 実測（2026-12-09）: 公開中の一式 4b092f95 を、検証 EC2 の /usr/bin・/usr/lib・
// /etc・docs の正規ファイル 18,981 本（Ubuntu）と手元の Windows 11 の
// System32・drivers・C:\Windows 直下の 4,583 本に当てた。件数は「一致した正規ファイルの数」。
//
// 「端末」と書いた件数は、検証用の Windows（ENDPOINT-01）の手動スキャンの結果
// （2026-12-24、公開中の一式 25c55ece、33,340 ファイル）。置き場所はどれも正規の
// もの（SSM の出力・Edge のキャッシュと辞書・Go のキャッシュ）だった。
// 「手元」は同じ一式を Windows 11 の Program Files の 3,544 本に当てた件数（同日）。
var noisyImports = []noisyImport{
	{"maldocs/maldoc_somerules.yar", "maldoc_getEIP_method_1",
		"6 バイトの命令列（call $+5; pop reg）だけ。位置独立コードの定石で、Linux 1,995 本・Windows 14 本に一致"},
	{"maldocs/Maldoc_PowerPointMouse.yar", "powershell",
		"\"powershell\" の 1 語だけ（大小を問わない）。Linux 102 本（文書・スクリプト）・Windows 26 本"},
	{"maldocs/Maldoc_PowerPointMouse.yar", "ppaction",
		"\"ppaction\" の 1 語だけ。Windows の System32 の 4 本・Linux の 1 本に一致"},
	{"packers/Javascript_exploit_and_obfuscation.yar", "possible_includes_base64_packed_functions",
		"作者の meta が hide = true（単独で報告する想定ではない）。base64 の語と英数字の並びで Linux 59 本・Windows 63 本"},
	{"malware/MALW_Miscelanea.yar", "spyeye",
		"data_end・bot_version など一般的な語のどれか 1 つ。作者の filetype は memory。Linux 61 本"},
	{"malware/MALW_Miscelanea.yar", "spyeye_plugins",
		"config.dat・rdp.dll など（作者の注記でも「may raise some FP」）のどれか 1 つ。Linux 5 本・Windows 1 本（KernelBase.dll）"},
	{"malware/MALW_Miscelanea_Linux.yar", "rootkit",
		"カーネルの関数名（sys_read・sys_kill …）34 個のうち 9 個。カーネルの見出し（syscall.ph）に一致"},
	{"malware/MALW_Rooter.yar", "RooterStrings",
		"5 バイト前後の語（seed・prot・nown）3 つ。gcc の cc1・lto-dump など Linux 39 本"},
	{"malware/MALW_Rooter.yar", "Rooter",
		"RooterCode or RooterStrings。RooterStrings を外すと参照が未定義になるので一緒に外す（RooterCode は残る）"},
	{"malware/MALW_Mailers.yar", "PM_Email_Sent_By_PHP_Script",
		"メールのヘッダ用。\"/usr/bin/php\" のどれか 1 つで file の magic.mgc に一致"},
	{"malware/TOOLKIT_THOR_HackTools.yar", "LinuxHacktool_eyes_screen",
		"GNU screen そのものの文字列。配布元の /usr/bin/screen に一致"},
	{"malware/MALW_Wimmie.yar", "WimmieStrings",
		"\"\\x00ScriptMan\" などのどれか 1 つ。Windows の SRH.dll に一致"},
	{"malware/MALW_Wimmie.yar", "Wimmie",
		"WimmieShellcode or WimmieStrings。WimmieStrings を外すと参照が未定義になるので一緒に外す（WimmieShellcode は残る）"},
	{"malware/RAT_Cerberus.yar", "Cerberus",
		"\"cerberus\" の 1 語だけで一致する（大小を問わない）。作者の filetype は memory。端末 76 本（SSM の出力 74 本・Edge のパスワード辞書 2 本）"},
	{"maldocs/maldoc_somerules.yar", "maldoc_find_kernel32_base_method_1",
		"fs:[30h]（PEB）を読む 6〜7 バイトの命令だけ。32 ビットの正規の DLL にもある。端末 10 本・手元 4 本（vrfauto.dll など）"},
	{"maldocs/maldoc_somerules.yar", "maldoc_indirect_function_call_3",
		"push [edi+x]; call [edi+y] の 9 バイト（うち固定は 4 バイト）だけ。端末 1 本"},
	{"maldocs/Maldoc_PDF.yar", "possible_exploit",
		"PDF の印を求めるのは最初の枝だけで、残りの枝は \"Array\"・\"unescape\" などの語で任意のファイルに一致する。端末 1 本"},
	{"malware/MALW_Miscelanea.yar", "memory_shylock",
		"\"id=\" と 32 桁の 16 進だけで一致する。名前のとおりメモリ用。端末 9 本（Edge のキャッシュ・履歴）"},
	{"malware/MALW_Miscelanea.yar", "shylock",
		"MASTER・MTX_・_SHUTDOWN など一般的な語 3 つ。端末 3 本・検証用の RHEL 3 本（2026-12-16、27,705 ファイル）"},
	{"malware/MALW_Warp.yar", "WarpStrings",
		"\"wyle\" の 4 文字だけで一致する。端末 3 本・手元 1 本（EdgeWebView の言語ファイル）・RHEL 1 本"},
	{"malware/MALW_Warp.yar", "Warp",
		"WarpCode or WarpStrings。WarpStrings を外すと参照が未定義になるので一緒に外す（WarpCode は残る）"},
	{"malware/MALW_Surtr.yar", "SurtrStrings",
		"\"Prod.t\"・\"Burn\\\" など短い語のどれか 1 つ。端末 2 本"},
	{"malware/MALW_Surtr.yar", "Surtr",
		"SurtrStrings or SurtrCode。SurtrStrings を外すと参照が未定義になるので一緒に外す（SurtrCode は残る）"},
	{"malware/MALW_Scarhikn.yar", "ScarhiknStrings",
		"\"haha123\" だけで一致する。端末 2 本（パスワード辞書）"},
	{"malware/MALW_Scarhikn.yar", "Scarhikn",
		"ScarhiknCode or ScarhiknStrings。ScarhiknStrings を外すと参照が未定義になるので一緒に外す（ScarhiknCode は残る）"},
}

// NoisyImport は、その場所のその名前に NoisyTag を付けるかどうかを返す。
func NoisyImport(filePath, name string) bool {
	for _, n := range noisyImports {
		if n.path == filePath && n.name == name {
			return true
		}
	}
	return false
}

// Noisy は、DB の tags に NoisyTag があるかどうかを返す（本文の見出しは見ない。
// 作者の印ではないので）。
func Noisy(r Rule) bool {
	for _, t := range r.Tags {
		if strings.EqualFold(t, NoisyTag) {
			return true
		}
	}
	return false
}

// Undistributed は、端末へ配らないルールかどうかを返す（情報用か、誤検知が多いか）。
func Undistributed(r Rule) bool { return Informational(r) || Noisy(r) }
