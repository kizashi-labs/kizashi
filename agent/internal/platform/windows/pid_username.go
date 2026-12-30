//go:build windows

package windows

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// usernameForPID は PID からトークン所有者を DOMAIN\user 形式で返す。
// 解決できないときは空文字を返す。
//
// ─── なぜ要るか ──────────────────────────────────────────────
//
// サーバの UEBA (detection の checkUEBAAnomaly) は、**利用者名の無いイベントを
// 入口で捨てる**。network / dns イベントに利用者が乗っていなかった間、
// dns_query_count や network_bytes は何件流れても 0 件のままだった。検知が
// 弱かったのではなく、材料が届いていなかった。
//
// ─── 空を返すことについて ────────────────────────────────────
//
// **空は「不明」であって「誰でもない」ではない。** 呼び出し側は空のときに
// フィールドを埋めず、ingestion はキーごと出さない。空文字を利用者名として
// 流すと、全プロセスの通信が「空文字という名の利用者」1人に合流し、
// ベースラインがその合流した分布になって実在の利用者の異常が薄まる。
//
// 他の利用者のプロセスに対する OpenProcess は権限で失敗しうる（エージェントは
// SYSTEM で動く想定だが、保護プロセスには届かない）。失敗は正常な結果であり、
// 握り潰しでもフォールバックでもない。
//
// ─── キャッシュ ──────────────────────────────────────────────
//
// **キャッシュは飾りではない。** これは network / dns イベントごとに呼ばれる。
// 1件ごとに OpenProcess + OpenProcessToken + LookupAccountSid を回すのは
// エンドポイントのエージェントとして許容できない。
//
// PID は再利用されるので、キャッシュは有限時間で捨てる必要がある —— ここでは
// エントリ数で上限を切り、超えたら丸ごと捨てる。プロセス起動が激しい端末ほど
// 早く捨てられるので、PID 再利用に追随する向きに働く。**時刻を使わないのは、
// 単調時計の扱いを増やさずに済ませるため。**
const pidUserCacheMax = 4096

var (
	pidUserMu    sync.Mutex
	pidUserCache = map[uint32]string{}
)

// errNoPID は PID が 0 のとき。失敗ではなく「引く相手がいない」。
var errNoPID = errors.New("pid is zero")

// usernameForPID はキャッシュ付きの解決。err != nil は「引けなかった」で、
// 呼び出し側はフィールドを埋めない。
//
// **値ではなくエラーで失敗を返す。** 空文字を返す設計にすると、呼び出し側が
// 「解決できなかった」と「利用者名が空文字だった」を区別できない。
// agentcontract の TestAgentFailuresAreNotAnsweredWithAValue が数えているのは
// まさにこの形で、返り値の型で区別できるなら台帳を増やす理由が無い。
func usernameForPID(pid uint32) (string, error) {
	if pid == 0 {
		return "", errNoPID
	}

	pidUserMu.Lock()
	if name, ok := pidUserCache[pid]; ok {
		pidUserMu.Unlock()
		if name == "" {
			// 前回引けなかったことを覚えている。再試行しない。
			return "", errUnresolved
		}
		return name, nil
	}
	pidUserMu.Unlock()

	name, err := lookupUsernameForPID(pid)

	pidUserMu.Lock()
	if len(pidUserCache) >= pidUserCacheMax {
		// PID の再利用に追随するため、丸ごと捨てて作り直す。
		pidUserCache = make(map[uint32]string, pidUserCacheMax)
	}
	// 失敗も覚える。失敗を毎回引き直すのが一番高くつく。
	pidUserCache[pid] = name
	pidUserMu.Unlock()
	return name, err
}

// errUnresolved は前回引けなかったことをキャッシュから返すとき。
var errUnresolved = errors.New("username unresolved")

// lookupUsernameForPID はキャッシュを介さずにトークン所有者を引く。
func lookupUsernameForPID(pid uint32) (string, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		// 権限不足・既に終了。どちらも「不明」で、異常ではない。
		return "", fmt.Errorf("open process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	return tokenUsername(handle, pid)
}

// tokenUsername は開いたプロセスハンドルのトークン所有者を DOMAIN\user で返す。
func tokenUsername(handle windows.Handle, pid uint32) (string, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &token); err != nil {
		return "", fmt.Errorf("open token %d: %w", pid, err)
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("token user %d: %w", pid, err)
	}
	account, domain, _, err := user.User.Sid.LookupAccount("")
	if err != nil {
		return "", fmt.Errorf("lookup sid %d: %w", pid, err)
	}
	// process_collector.go の evt.Username と同じ表記に揃える。
	// 揃っていないと、同じ利用者が UEBA のベースライン上で別人になる。
	return domain + "\\" + account, nil
}

// ─── 開始時刻で確かめる版（image_load / registry） ──────────────
//
// usernameForPID のキャッシュは PID だけを鍵にするので、PID が使い回されると
// **前のプロセスの利用者を返しうる**（4096 件で丸ごと捨てるまで残る）。
// network / dns はこれで運用しているが、image_load は 1 台で 1 日 20 万件
// （検証 EC2 の実測、2026-12-08）あり、しかも署名検証の待ちを挟んでから
// 引くので、使い回しに当たる機会が桁違いに多い。**別人の名前は、名前が
// 無いより悪い** —— UEBA のベースラインを別の利用者へ静かに混ぜる。
//
// そこで (PID, 開始時刻) を鍵にし、開始時刻と利用者を**同じハンドルから**
// 引く（別々に開くと、その間に使い回されうる）。イベントより後に始まった
// プロセスは、イベントの主ではないので名前を返さない
// （collector.LoaderCandidate と同じ判定）。

// errStartedAfter は、その PID のプロセスがイベントより後に始まっていたとき。
// PID が使い回された後なので、引いた名前はイベントの主のものではない。
var errStartedAfter = errors.New("process started after the event (pid reused)")

type pidStartKey struct {
	pid   uint32
	start int64
}

var (
	procUserMu    sync.Mutex
	procUserCache = map[pidStartKey]string{}
)

// usernameForProcessAt は、時刻 at に PID pid で動いていたプロセスの利用者を返す。
// 引けないとき・PID が使い回されていたときはエラーで、呼び出し側は欄を埋めない。
func usernameForProcessAt(pid uint32, at time.Time) (string, error) {
	if pid == 0 {
		return "", errNoPID
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		// 権限不足・既に終了。どちらも「不明」で、異常ではない。
		return "", fmt.Errorf("open process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(handle) }()

	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &created, &exited, &kernel, &user); err != nil {
		return "", fmt.Errorf("process times %d: %w", pid, err)
	}
	start := time.Unix(0, created.Nanoseconds())
	if !at.IsZero() && start.After(at) {
		return "", errStartedAfter
	}
	key := pidStartKey{pid: pid, start: created.Nanoseconds()}

	procUserMu.Lock()
	if name, ok := procUserCache[key]; ok {
		procUserMu.Unlock()
		if name == "" {
			return "", errUnresolved
		}
		return name, nil
	}
	procUserMu.Unlock()

	name, err := tokenUsername(handle, pid)

	procUserMu.Lock()
	if len(procUserCache) >= pidUserCacheMax {
		procUserCache = make(map[pidStartKey]string, pidUserCacheMax)
	}
	// 失敗も覚える（usernameForPID と同じ理由）。鍵に開始時刻があるので、
	// 同じ PID の次のプロセスには持ち越さない。
	procUserCache[key] = name
	procUserMu.Unlock()
	return name, err
}
