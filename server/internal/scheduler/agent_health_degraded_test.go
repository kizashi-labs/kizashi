package scheduler

import (
	"strings"
	"testing"
)

func TestDegradedFromDetail(t *testing.T) {
	cases := []struct {
		name, mode, detail string
		alert              bool
		sensors            []string
	}{
		// 実測の値（2026-11-16、Windows 2 台）。保護プロセスだけなので鳴らさない。
		{"旧版 memscan の保護プロセスだけ", "failed",
			"memscan=failed(開けなかったプロセス 12 件 / 列挙 113 件)", false, nil},
		// ★**以前はここが鳴らなかった。** 'poll' しか見ていなかった。
		{"ETW の見張りが沈黙を報告", "failed",
			"etw_remote_thread=failed(ETW セッション EDR-Agent-RemoteThread は動いているが、30m0s 1 件も届いていない)",
			true, []string{"etw_remote_thread"}},
		// 旧版 memscan と本物の劣化が同居したら、本物だけで鳴らす。
		{"旧版 memscan と ETW の沈黙", "failed",
			"etw_dns=failed(x) memscan=failed(開けなかったプロセス 12 件 / 列挙 113 件)",
			true, []string{"etw_dns"}},
		// 新しい版の memscan（保護されていないのに開けなかった）は本物の死角。
		{"新版 memscan", "failed",
			"memscan=failed(保護されていないのに開けなかったプロセス 3 件 / 列挙 90 件)",
			true, []string{"memscan"}},
		{"Linux の降格（従来どおり）", "poll",
			"file=ebpf network=poll(no ebpf tag) process=ebpf", true, []string{"network"}},
		{"健全な Linux", "ebpf", "file=ebpf network=ebpf process=ebpf", false, nil},
		{"健全な Windows（新版は ok を送る）", "ok", "", false, nil},
		// 集約値が劣化を言うのに理由が読めないなら、健全に倒さない。
		{"理由が空", "failed", "", true, nil},
		{"理由が読めない", "poll", "???", true, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, alert := degradedFromDetail(tc.mode, tc.detail)
			if alert != tc.alert {
				t.Fatalf("alert = %v, want %v (sensors=%+v)", alert, tc.alert, got)
			}
			var names []string
			for _, s := range got {
				names = append(names, s.Sensor)
			}
			if strings.Join(names, ",") != strings.Join(tc.sensors, ",") {
				t.Errorf("sensors = %v, want %v", names, tc.sensors)
			}
		})
	}
}

func TestDegradedDescriptionNamesTheSensorAndReason(t *testing.T) {
	s, _ := degradedFromDetail("failed", "etw_registry=failed(30m0s 1 件も届いていない)")
	d := degradedDescription(s, "")
	for _, want := range []string{"etw_registry", "30m0s 1 件も届いていない", "監視されていません"} {
		if !strings.Contains(d, want) {
			t.Errorf("本文に %q がありません: %s", want, d)
		}
	}
	if strings.Contains(d, "eBPF") {
		t.Errorf("failed の本文に Linux の eBPF 降格の説明が混ざっています: %s", d)
	}
}
