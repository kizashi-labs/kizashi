package collector

import "strings"

// UsernameFromKernelUserSID は NT Kernel Logger の ProcessStart が持つ `UserSID` の値から
// 利用者名（`DOMAIN\user`。トークンから引く経路と同じ形）を返す。
//
// ─── なぜ要るか ──────────────────────────────────────────────
//
// エージェントは開始を見てからプロセスのトークンを開いて利用者名を読むので、
// **すぐ終わるプロセスは開く前に消えて利用者名が空になる**。4688 から補う経路
// （CompleteUserFromAudit）もあるが、それは監査ポリシーが「プロセスの作成」を
// 記録している端末でしか効かない。実測 (2026-11-24、直近 6 時間の process/create):
// ENDPOINT-01 は 309 件中 140 件（45%）、ENDPOINT-02 は 288 件中 24 件（8%）が空で、
// 大半は SSM が起動する短命な powershell.exe だった。
//
// カーネルの ProcessStart は作成の時点でトークンの利用者を載せている。**イベント
// そのものに入っているので、プロセスが終わっていても、PID が使い回されても
// 取り違えない。**
//
// ─── 値の形（実測） ──────────────────────────────────────────
//
// この値は TDH（TdhFormatProperty）が整形した文字列で届く。MOF の型は WBEMSID
// （TOKEN_USER ＋ SID）だが、**TDH は SID 文字列でもバイト列でもなく、
// LookupAccountSid 済みの `\\DOMAIN\user` を返す**。実測 (2026-11-24、Windows 11
// の NT Kernel Logger、開始・rundown 512 件すべて):
//
//	\\DESKTOP-XXXXXXX\PC          388 件
//	\\NT AUTHORITY\SYSTEM          78 件
//	\\NT AUTHORITY\LOCAL SERVICE   33 件
//	\\NT AUTHORITY\NETWORK SERVICE  8 件
//	\\Window Manager\DWM-1          1 件
//
// トークン経路は `domain + "\" + account` なので、先頭の `\\` を落とせば同じ形になる。
//
// ★**口座を引けない SID のときの形は測れていない**（その SID を持つプロセスを
// 用意できなかった）。SID 文字列（`S-1-…`）で届けば resolve で引き、それ以外の
// 形は「不明」として ok=false を返す。**推測した形で利用者名を埋めない** ——
// 空は「不明」であって、取り違えた名前より安全（pid_username.go の注記。
// UEBA は利用者名ごとにベースラインを作るので、誤った名前は別人の分布を汚す）。
func UsernameFromKernelUserSID(v string, resolve func(sid string) (string, bool)) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	if strings.HasPrefix(v, "S-1-") {
		if resolve == nil {
			return "", false
		}
		name, ok := resolve(v)
		if !ok || name == "" {
			return "", false
		}
		return name, true
	}
	if !strings.HasPrefix(v, `\\`) {
		return "", false
	}
	name := v[2:]
	sep := strings.IndexByte(name, '\\')
	// `\\DOMAIN\user` の形だけを受ける。domain か account が欠けた形は測っていない。
	if sep <= 0 || sep == len(name)-1 || strings.Contains(name[sep+1:], `\`) {
		return "", false
	}
	return name, true
}

// CompleteUserFromKernel は開始イベントに利用者名が無ければ、カーネルの UserSID の値から補う。
// 既に入っていれば触らない（トークンから読んだ値が先）。
func CompleteUserFromKernel(evt *ProcessEvent, kernelUserSID string, resolve func(sid string) (string, bool)) {
	if evt == nil || evt.Username != "" {
		return
	}
	if name, ok := UsernameFromKernelUserSID(kernelUserSID, resolve); ok {
		evt.Username = name
	}
}
