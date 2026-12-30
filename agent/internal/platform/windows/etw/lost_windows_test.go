//go:build windows

package etw

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

// 実際のセッションを張って QUERY で欠落の累計を読めること。
//
// ★セッションを張るには管理者権限が要る。無い環境では飛ばす（CI の windows
// ランナーは管理者で走る）。**飛ばしたことは出力に出る**ので、緑を「読めた」と
// 読み違えないこと。
func TestQueryLostOnARealSession(t *testing.T) {
	s := NewRealTimeSession("EDR-Test-LostQuery")
	if err := s.Start(); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Skip("ETW セッションを張る権限がありません（管理者で走らせると測れます）")
		}
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = s.Stop() }()

	liveMu.Lock()
	_, tracked := live[s]
	liveMu.Unlock()
	if !tracked {
		t.Fatal("開始したセッションが控えにありません。欠落を数える相手から漏れます")
	}

	// 張ったばかりで消費者も居ないので値そのものは問わない。QUERY が通ること。
	if _, _, err := s.Lost(); err != nil {
		t.Fatalf("Lost: %v", err)
	}

	// 止める前後で累計が減らないこと。減るとサーバは agent の再起動と読み、
	// 同じ欠落を 2 度数える。
	evBefore, rtBefore := lostTotals()
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if evAfter, rtAfter := lostTotals(); evAfter < evBefore || rtAfter < rtBefore {
		t.Errorf("止めた後に累計が減りました: events %d→%d, buffers %d→%d",
			evBefore, evAfter, rtBefore, rtAfter)
	}
	liveMu.Lock()
	_, tracked = live[s]
	liveMu.Unlock()
	if tracked {
		t.Error("止めたセッションが控えに残っています")
	}
	if ev, rt, err := s.Lost(); err != nil || ev != 0 || rt != 0 {
		t.Errorf("止めた後の Lost = (%d, %d, %v), want (0, 0, nil)", ev, rt, err)
	}
}

// QUERY が失敗しても、最後に読めた累計を足し続けること（合計を減らさない）。
// 0 にすると 100 → 0 → 100 になり、サーバは同じ 100 件をもう 1 度数える。
func TestLostTotalsKeepLastKnownOnQueryFailure(t *testing.T) {
	s := &RealTimeSession{}
	liveMu.Lock()
	baseEv, baseRt := retiredEvents, retiredBuffers
	// 存在しない handle なので QUERY は必ず失敗する。
	live[s] = &liveSession{handle: 0xdeadbeef, name: "edr-test-no-such-session", lastEvents: 100, lastBuffers: 4}
	liveMu.Unlock()
	t.Cleanup(func() {
		liveMu.Lock()
		delete(live, s)
		retiredEvents, retiredBuffers = baseEv, baseRt
		liveMu.Unlock()
	})

	ev0, rt0 := lostTotals()
	if ev0 < baseEv+100 || rt0 < baseRt+4 {
		t.Fatalf("読めなかったセッションの分が落ちました: events=%d buffers=%d", ev0, rt0)
	}
	retireLive(s)
	ev1, rt1 := lostTotals()
	if ev1-baseEv < 100 || rt1-baseRt < 4 {
		t.Fatalf("止めたら合計が減りました: %d/%d → %d/%d", ev0, rt0, ev1, rt1)
	}
}
