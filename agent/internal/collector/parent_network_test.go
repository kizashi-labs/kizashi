package collector

import "testing"

// 接続イベントに実体のパスを埋める。Linux の comm（16 バイト）や Windows ETW の空の
// 名前では、プロセスで除外する根拠にならない（2026-10-23、SSM の定期通信が C2 ビーコンで鳴った）。
func TestEnrichNetworkFillsImagePathAndEmptyName(t *testing.T) {
	r := NewParentResolver()
	r.Observe(4242, 1, "ssm-agent-worker", "/snap/amazon-ssm-agent/13349/ssm-agent-worker")

	linux := NetworkEvent{PID: 4242, ProcessName: "ssm-agent-worke"}
	r.EnrichNetwork(&linux)
	if linux.ImagePath != "/snap/amazon-ssm-agent/13349/ssm-agent-worker" {
		t.Fatalf("実体のパスを埋めていません: %q", linux.ImagePath)
	}
	if linux.ProcessName != "ssm-agent-worke" {
		t.Fatalf("端末が送った名前を書き換えました: %q", linux.ProcessName)
	}

	etw := NetworkEvent{PID: 4242} // ETW 経路は PID しか持たない
	r.EnrichNetwork(&etw)
	if etw.ProcessName != "ssm-agent-worker" || etw.ImagePath == "" {
		t.Fatalf("空の名前とパスを埋めていません: %+v", etw)
	}

	kept := NetworkEvent{PID: 4242, ImagePath: "/already/known"}
	r.EnrichNetwork(&kept)
	if kept.ImagePath != "/already/known" {
		t.Fatalf("端末が送ったパスを上書きしました: %q", kept.ImagePath)
	}

	none := NetworkEvent{PID: 0}
	r.EnrichNetwork(&none) // PID 0 は引かない（落ちないこと）
	var nilR *ParentResolver
	nilR.EnrichNetwork(&linux) // nil でも落ちない
}
