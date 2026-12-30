//go:build windows

package windows

import (
	"errors"
	"os"
	"os/user"
	"strings"
	"testing"
	"time"

	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
)

// usernameForProcessAt は image_load / registry の利用者名を引く（P4-14）。
// 自分自身のプロセスで、実在の利用者名を往復で引き当てる。
func TestUsernameForProcessAtResolvesSelf(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skipf("自分の利用者名を引けない: %v", err)
	}
	pid := uint32(os.Getpid())

	got, err := usernameForProcessAt(pid, time.Now())
	if err != nil {
		t.Fatalf("自分のプロセスの利用者名を引けません: %v", err)
	}
	if !strings.EqualFold(got, me.Username) {
		t.Fatalf("利用者名 %q, want %q（process_collector と同じ DOMAIN\\user 表記）", got, me.Username)
	}

	// 2 回目はキャッシュから同じ値。
	again, err := usernameForProcessAt(pid, time.Now())
	if err != nil || again != got {
		t.Fatalf("2 回目: %q, %v（want %q）", again, err, got)
	}
}

// イベントより後に始まったプロセスは、イベントの主ではない（PID の使い回し）。
// **別人の名前は、名前が無いより悪い**ので、名前を返さないこと。
func TestUsernameForProcessAtRefusesProcessStartedAfterTheEvent(t *testing.T) {
	// このテストのプロセスは、1970 年のイベントより必ず後に始まっている。
	_, err := usernameForProcessAt(uint32(os.Getpid()), time.Unix(0, 0).Add(time.Hour))
	if !errors.Is(err, errStartedAfter) {
		t.Fatalf("err = %v, want errStartedAfter", err)
	}
}

func TestUsernameForProcessAtZeroPID(t *testing.T) {
	if _, err := usernameForProcessAt(0, time.Now()); !errors.Is(err, errNoPID) {
		t.Fatalf("err = %v, want errNoPID", err)
	}
}

// actorTime は判定に使う「起きた時刻」。ETW のヘッダの時刻を使い、無いときと
// 先の時刻（時刻源の取り違え）のときだけ届いた時刻に戻す（#2334）。
func TestActorTimePrefersTheETWHeaderTime(t *testing.T) {
	now := time.Now()
	ev := func(ts time.Time) *etw.Event {
		e := &etw.Event{EventData: map[string]string{}}
		e.System.TimeCreated.SystemTime = ts
		return e
	}
	occurred := now.Add(-800 * time.Millisecond) // バッファで遅れて届いた
	if got := actorTime(ev(occurred), now); !got.Equal(occurred) {
		t.Errorf("ヘッダの時刻 %v を使うはずが %v", occurred, got)
	}
	if got := actorTime(ev(time.Time{}), now); !got.Equal(now) {
		t.Errorf("ヘッダが空なら届いた時刻 %v のはずが %v", now, got)
	}
	if got := actorTime(ev(now.Add(time.Hour)), now); !got.Equal(now) {
		t.Errorf("先の時刻なら届いた時刻 %v のはずが %v", now, got)
	}
}
