package rules

import (
	"testing"
	"time"
)

func TestBeaconImageExcluded_SSMAgentAtFixedPaths(t *testing.T) {
	pats := defaultBeaconExcludedImages()
	cases := []struct {
		img  string
		want bool
	}{
		// 実測した置き場所（検証EC2 の 4 台）
		{`C:\Program Files\Amazon\SSM\ssm-agent-worker.exe`, true},
		{`c:\program files\amazon\ssm\SSM-AGENT-WORKER.EXE`, true}, // Windows は大小を区別しない
		{`C:\Program Files\Amazon\SSM\amazon-ssm-agent.exe`, true},
		{"/snap/amazon-ssm-agent/11797/ssm-agent-worker", true},
		{"/snap/amazon-ssm-agent/11797/amazon-ssm-agent", true},
		{"/usr/bin/ssm-agent-worker", true},
		{"/usr/bin/ssm-session-worker", true},

		// 名前は同じでも置き場所が違えば外さない
		{"/tmp/ssm-agent-worker", false},
		{"/home/ubuntu/ssm-agent-worker", false},
		{`C:\Users\Public\ssm-agent-worker.exe`, false},
		{`C:\Program Files\Amazon\SSM\sub\ssm-agent-worker.exe`, false},
		{"/snap/amazon-ssm-agent/11797/x/ssm-agent-worker", false}, // * は / を跨がない
		{"/USR/BIN/ssm-agent-worker", false},                       // Unix は大小を区別する
		{"/usr/bin/curl", false},

		// 名前だけ・空は外さない（process_name で外す穴を作らない）
		{"ssm-agent-worker", false},
		{"ssm-agent-worker.exe", false},
		{"", false},
	}
	for _, c := range cases {
		if got := beaconImageExcluded(c.img, pats); got != c.want {
			t.Errorf("beaconImageExcluded(%q) = %v, want %v", c.img, got, c.want)
		}
	}
}

func TestParseBeaconExcludeImages_RejectsBareNames(t *testing.T) {
	got := parseBeaconExcludeImages(` /opt/vendor/agent , ssm-agent-worker, D:\Tools\poller.exe, /opt/[bad , `)
	want := []string{"/opt/vendor/agent", `D:\Tools\poller.exe`}
	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	if !beaconImageExcluded(`d:\tools\POLLER.exe`, got) {
		t.Error("環境変数で足した Windows パスが大小を無視して一致しない")
	}
}

func TestBeaconImagePath_NeverReadsProcessName(t *testing.T) {
	if got := beaconImagePath(map[string]interface{}{"process_name": "ssm-agent-worker"}); got != "" {
		t.Fatalf("process_name から読んだ: %q", got)
	}
	if got := beaconImagePath(map[string]interface{}{"image_path": "/usr/bin/x", "Image": "/y"}); got != "/usr/bin/x" {
		t.Fatalf("got %q", got)
	}
}

// エンジンを通して: SSM の実体からの定期通信は鳴らず、同じ周期でも
// process_name だけ SSM を名乗る（image_path が別の場所）通信は鳴る。
func TestRuleEngine_BeaconSkipsSSMAgentImageOnly(t *testing.T) {
	run := func(flat map[string]interface{}) bool {
		e := NewRuleEngine()
		base := time.Now().Add(-time.Hour)
		fired := false
		for i := 0; i < 20; i++ {
			// Observe は time.Now を使うので、エンジンが使う判定 beaconCounts を
			// 通したうえで、時刻を注入できる observeAt を呼ぶ。
			if !e.beaconCounts(flat) {
				continue
			}
			if e.beacon.observeAt("agent-1", "52.195.199.180", 512, base.Add(time.Duration(i)*time.Minute)) != nil {
				fired = true
			}
		}
		return fired
	}
	ssm := map[string]interface{}{
		"dst_ip": "52.195.199.180", "dst_port": float64(443),
		"process_name": "ssm-agent-worker",
		"image_path":   "/snap/amazon-ssm-agent/11797/ssm-agent-worker",
	}
	if run(ssm) {
		t.Error("決まった置き場所の SSM エージェントの通信でビーコンが鳴った")
	}
	spoof := map[string]interface{}{
		"dst_ip": "52.195.199.180", "dst_port": float64(443),
		"process_name": "ssm-agent-worker",
		"image_path":   "/dev/shm/ssm-agent-worker",
	}
	if !run(spoof) {
		t.Error("名前だけ SSM を名乗る通信でビーコンが鳴らなかった（除外が広すぎる）")
	}
	legacy := map[string]interface{}{ // image_path を付けない古い agent
		"dst_ip": "52.195.199.180", "dst_port": float64(443),
		"process_name": "ssm-agent-worker",
	}
	if !run(legacy) {
		t.Error("image_path の無いイベントを除外した（判定できないものは外さない）")
	}
}
