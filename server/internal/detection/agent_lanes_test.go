package detection

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"
)

func TestAgentKeyFromSubject(t *testing.T) {
	for in, want := range map[string]string{
		"events.065bf42f-4a53-483f-983f-6356f4e27dd1.file": "065bf42f-4a53-483f-983f-6356f4e27dd1",
		"events.a1.process":   "a1",
		"events.a1.file.more": "a1",
		"cloud.events.x":      "cloud.events.x",
		"events..file":        "events..file",
	} {
		if got := agentKeyFromSubject(in); got != want {
			t.Errorf("agentKeyFromSubject(%q) = %q, want %q", in, got, want)
		}
	}
}

// 同じ端末は、イベント種別が違っても同じレーン。
func TestSameAgentSameLane(t *testing.T) {
	l := newAgentLanes(20, 1)
	a := l.laneFor("events.agent-1.file")
	for _, typ := range []string{"process", "network", "auth", "dns"} {
		if b := l.laneFor("events.agent-1." + typ); b != a {
			t.Fatalf("同じ端末の %s が別のレーン (%d != %d)", typ, b, a)
		}
	}
}

// 端末が多ければ、複数のレーンに散る（並列度を失っていない）。
func TestAgentsSpreadAcrossLanes(t *testing.T) {
	l := newAgentLanes(20, 1)
	used := map[int]bool{}
	for i := 0; i < 200; i++ {
		used[l.laneFor(fmt.Sprintf("events.agent-%d.file", i))] = true
	}
	if len(used) < 15 {
		t.Fatalf("200 端末が %d レーンにしか散りません", len(used))
	}
}

// **同じ端末のイベントは、届いた順に処理される。** 以前はメッセージごとに
// goroutine を起こしていたので、処理時間のばらつきで順序が入れ替わった。
func TestPerAgentOrderIsPreserved(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := newAgentLanes(8, 64)
	l.run(ctx)

	const agents, perAgent = 6, 200
	var mu sync.Mutex
	seen := map[string][]int{}
	var wg sync.WaitGroup
	wg.Add(agents * perAgent)
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < perAgent; i++ {
		for a := 0; a < agents; a++ {
			agent := fmt.Sprintf("agent-%d", a)
			seq := i
			d := time.Duration(rng.Intn(200)) * time.Microsecond
			l.submit("events."+agent+".file", func() {
				time.Sleep(d) // 処理時間のばらつき
				mu.Lock()
				seen[agent] = append(seen[agent], seq)
				mu.Unlock()
				wg.Done()
			})
		}
	}
	wg.Wait()
	for agent, got := range seen {
		for i, v := range got {
			if v != i {
				t.Fatalf("%s の %d 番目に %d が処理されました（順序が入れ替わった）", agent, i, v)
			}
		}
	}
}

// 停止後の submit は詰まらない（再配信に任せる）。
func TestSubmitAfterShutdownDoesNotBlock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	l := newAgentLanes(1, 0)
	l.run(ctx)
	cancel()
	time.Sleep(10 * time.Millisecond)
	done := make(chan struct{})
	go func() { l.submit("events.a.file", func() {}); l.submit("events.a.file", func() {}); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("停止後の submit が詰まりました")
	}
}
