package collector

import (
	"encoding/xml"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Windows のセキュリティ監査 4688（プロセスの作成）から、コマンドラインの全文を補う。
//
// カーネルのプロセス開始イベント（ETW）はコマンドラインを 512 文字（UTF-16）で切る。
// 1.4.33 で、上限まで埋まっていれば PEB（プロセス自身の全文）を読んで補うようにしたが、
// **1 秒も動かずに終わるプロセスは、エージェントが見たときにはもう居ない。**
// 実測 (2026-10-29、WIN-ENDPOINT-02、24 時間): 512 文字で残った PowerShell 221 件は
// すべて、開始と終了のイベントが同じ配送のまとまりで届いていた（寿命の中央値 0 秒）。
//
// 4688 は作成の時点で OS が記録するので、短命なプロセスでも全文が残る。ただし
// 「プロセス作成の監査」と「コマンドラインを含める」（ProcessCreationIncludeCmdLine_Enabled）
// の 2 つが有効な端末でだけ届く。既定では両方とも無効（検証端末 2 台とも無効だった）。
// **エージェントは監査ポリシーを変えない**（端末のセキュリティ設定は管理者が GPO などで決める）。

// CmdlineAudit は 4688 で見た「pid → 全文」を短い間だけ覚える。
type CmdlineAudit struct {
	mu       sync.Mutex
	byPID    map[uint32]auditEntry
	lastSeen time.Time
	now      func() time.Time
}

type auditEntry struct {
	cmd string
	sid string // 新しいプロセスの利用者の SID（UserSIDFromAudit 参照）。無ければ空
	at  time.Time
}

const (
	// cmdlineAuditTTL — 4688 と ETW の開始イベントの時間差はふつう 1〜2 秒。pid は使い回される
	// ので、長く覚えると別のプロセスの全文を取り違える。
	cmdlineAuditTTL = 30 * time.Second
	// cmdlineAuditActiveFor — この間に 4688 が 1 件でも届いていれば「監査が効いている」と見る。
	// 効いていない端末で、切れた開始イベントを毎回待たせないため。
	cmdlineAuditActiveFor = 10 * time.Minute
	// cmdlineAuditMax — 覚える件数の上限（プロセスを大量に作る端末で膨らませない）。
	cmdlineAuditMax = 4096
)

// NewCmdlineAudit は空の記録を作る。
func NewCmdlineAudit() *CmdlineAudit {
	return &CmdlineAudit{byPID: make(map[uint32]auditEntry), now: time.Now}
}

// Put は 4688 で見た全文を覚える。同じ pid は新しい方で置き換える（使い回し）。
func (a *CmdlineAudit) Put(pid uint32, cmd string) { a.PutWithSID(pid, cmd, "") }

// PutWithSID は全文と、新しいプロセスの利用者の SID を覚える。
func (a *CmdlineAudit) PutWithSID(pid uint32, cmd, sid string) {
	if a == nil || pid == 0 || cmd == "" {
		return
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastSeen = now
	if len(a.byPID) >= cmdlineAuditMax {
		for k, e := range a.byPID {
			if now.Sub(e.at) > cmdlineAuditTTL {
				delete(a.byPID, k)
			}
		}
		if len(a.byPID) >= cmdlineAuditMax {
			// それでも溢れるなら 1 件捨てる（どれでもよい。TTL 内の取りこぼしは 512 のまま残るだけ）。
			for k := range a.byPID {
				delete(a.byPID, k)
				break
			}
		}
	}
	a.byPID[pid] = auditEntry{cmd: cmd, sid: sid, at: now}
}

// Full は pid の全文を返す。**ETW の値（prefix）で始まり、それより長いときだけ。**
// 先頭が食い違うのは別のプロセス（pid の使い回し）か、取り違えなので採らない。
func (a *CmdlineAudit) Full(pid uint32, prefix string) (string, bool) {
	if a == nil || pid == 0 {
		return "", false
	}
	now := a.now()
	a.mu.Lock()
	e, ok := a.byPID[pid]
	a.mu.Unlock()
	if !ok || now.Sub(e.at) > cmdlineAuditTTL {
		return "", false
	}
	if len(e.cmd) > len(prefix) && strings.HasPrefix(e.cmd, prefix) {
		return e.cmd, true
	}
	return "", false
}

// Active は 4688 が最近届いているか（監査ポリシーが効いているか）。
func (a *CmdlineAudit) Active() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.lastSeen.IsZero() && a.now().Sub(a.lastSeen) <= cmdlineAuditActiveFor
}

// ParseProcessCreation4688 は 4688 の XML（EvtRender の出力）から pid とコマンドラインを取る。
// NewProcessId は "0x1a2b" の 16 進。CommandLine が無い（ポリシーで含めていない）なら ok=false。
func ParseProcessCreation4688(xmlStr string) (pid uint32, cmd string, ok bool) {
	pid, cmd, _, ok = ParseProcessCreation4688Detail(xmlStr)
	return pid, cmd, ok
}

// ParseProcessCreation4688Detail は pid・コマンドラインに加えて、新しいプロセスの利用者の SID を返す。
//
// **TargetUserSid は「起動した側と別の利用者で動くとき」だけ埋まる**（runas など）。ふだんは
// `TargetUserSid=S-1-0-0`・`TargetUserName=-` で、新しいプロセスは起動した側（Subject）と同じ
// 利用者で動く。実物（2026-11-08、ENDPOINT-02 の netsh.exe）は Subject=S-1-5-18（SYSTEM）・
// Target=S-1-0-0 だった。名前（`WIN-ENDPOINT-02$`）ではなく SID を返すのは、トークンから読む
// 経路（`NT AUTHORITY\SYSTEM`）と同じ形に引き直すため。
func ParseProcessCreation4688Detail(xmlStr string) (pid uint32, cmd, sid string, ok bool) {
	var ev struct {
		System struct {
			EventID int `xml:"EventID"`
		} `xml:"System"`
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
	}
	if xml.Unmarshal([]byte(xmlStr), &ev) != nil || ev.System.EventID != 4688 {
		return 0, "", "", false
	}
	var pidStr, subjectSID, targetSID string
	for _, d := range ev.Data {
		switch d.Name {
		case "NewProcessId":
			pidStr = strings.TrimSpace(d.Value)
		case "CommandLine":
			cmd = d.Value
		case "SubjectUserSid":
			subjectSID = strings.TrimSpace(d.Value)
		case "TargetUserSid":
			targetSID = strings.TrimSpace(d.Value)
		}
	}
	n, perr := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(pidStr), "0x"), 16, 32)
	if perr == nil && n != 0 && cmd != "" {
		sid = targetSID
		if sid == "" || sid == "S-1-0-0" {
			sid = subjectSID
		}
		if sid == "S-1-0-0" {
			sid = ""
		}
		return uint32(n), cmd, sid, true
	}
	return 0, "", "", false
}

// CompleteFromAudit は ETW の開始イベントのコマンドラインが 512 で切れたままなら、4688 の全文で補う。
//
// 4688 は作成の時点で書かれ、ETW は約 1 秒ごとにまとめて届くので、多くの場合は送る時点で
// 既に覚えている。まだ無ければ、**監査が効いている端末に限って** wait まで待つ。
// 待つのはこの場（呼び出し元の ETW の処理）で、別の goroutine に回して後から送ることはしない ——
// 開始イベントを遅らせると、すぐ起動した子が先に届き、親を引けなくなる（ParentResolver は届いた順に記録する）。
func CompleteFromAudit(evt *ProcessEvent, a *CmdlineAudit, wait time.Duration, sleep func(time.Duration)) {
	if evt == nil || !MayBeETWTruncated(evt.CommandLine) {
		return
	}
	const step = 50 * time.Millisecond
	for waited := time.Duration(0); ; waited += step {
		if full, ok := a.Full(evt.PID, evt.CommandLine); ok {
			evt.CommandLine = full
			return
		}
		if waited >= wait || !a.Active() {
			return
		}
		sleep(step)
	}
}

// UserSIDFor は pid の利用者の SID を返す。コマンドラインが 4688 の全文と**一致するときだけ**
// （ETW が 512 で切ったかもしれないときは前方一致）。pid の使い回しで別のプロセスの利用者を付けない。
func (a *CmdlineAudit) UserSIDFor(pid uint32, cmdPrefix string) (string, bool) {
	if a == nil || pid == 0 || cmdPrefix == "" {
		return "", false
	}
	now := a.now()
	a.mu.Lock()
	e, ok := a.byPID[pid]
	a.mu.Unlock()
	if !ok || e.sid == "" || now.Sub(e.at) > cmdlineAuditTTL {
		return "", false
	}
	// **切れているかもしれないときだけ前方一致を許す。** 切れていない全文で前方一致を
	// 許すと、使い回された pid の `cmd.exe /c whoami` に別の利用者の
	// `cmd.exe /c whoami /all` の利用者を付けてしまう（PR #1794 のレビュー）。
	if MayBeETWTruncated(cmdPrefix) {
		if !strings.HasPrefix(e.cmd, cmdPrefix) {
			return "", false
		}
	} else if e.cmd != cmdPrefix {
		return "", false
	}
	return e.sid, true
}

// CompleteUserFromAudit は開始イベントに利用者名が無ければ、4688 の SID から補う。
//
// エージェントは開始を見てからプロセスのトークンを開いて利用者名を読むので、**すぐ終わる
// プロセスは開く前に消えて利用者名が空になる**。実測 (2026-11-08、6 時間の開始イベント):
// ENDPOINT-02 は netsh 23/23・ngen 8/8・powershell 129/146、ENDPOINT-01 は compile 86/86・
// asm 52/52・logman 9/9 が利用者名なし。4688 は作成の時点で OS が書くので残っている。
// 待たない（ETW の開始は約 1 秒まとめて届き、4688 は作成時に書かれるので多くは既にある。
// 待つと子の開始が先に届いて親を引けなくなる —— CompleteFromAudit の注記）。
// resolve は SID を `domainccount` に引く（Windows 側。トークン経路と同じ形）。
func CompleteUserFromAudit(evt *ProcessEvent, a *CmdlineAudit, resolve func(sid string) (string, bool)) {
	if evt == nil || evt.Username != "" || resolve == nil {
		return
	}
	sid, ok := a.UserSIDFor(evt.PID, evt.CommandLine)
	if !ok {
		return
	}
	if name, ok := resolve(sid); ok && name != "" {
		evt.Username = name
	}
}
