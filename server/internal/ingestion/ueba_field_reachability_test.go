package ingestion

import (
	"encoding/json"
	"sort"
	"testing"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/detection"
)

// UEBA が「存在するか」を見るイベントフィールドが、ingestion の
// normalizeEventData が実際に出すキーであることを確かめる。
//
// ★ この検査が無かった間に起きていたこと:
//
//	checkUEBAAnomaly は event["imagePath"] / event["file_path"] / event["bytes"]
//	の3つを見ていた。**どれも、どのイベント種別にも存在しないキーだった。**
//	ingestion が出すのは image_path / path / bytes_sent+bytes_recv で、
//	Sigma のエイリアス層は imagePath→Image の片方向なので imagePath は生えない。
//
//	コンパイルは通る。ログも出ない。map の参照が ok=false になるだけなので、
//	対応するメトリクス (process_exec_count の一部 / file_op_count /
//	network_bytes) は4週間動かして 0 行だった。同じ検証環境で
//	exec_hour は 590,123 行あったので、「UEBA が動いていない」ようにも見えない。
//
// 生産側と消費側の両方を実際に走らせる検査だけがこの形の壊れ方を捕まえる。
func TestUEBASampledFieldsAreProducedByIngestion(t *testing.T) {
	// 各 proto 種別で、埋まりうる欄を埋めたイベントを1つずつ。
	events := []*v1.Event{
		{Type: v1.EventType_EVENT_TYPE_PROCESS, Payload: &v1.Event_Process{Process: &v1.ProcessEvent{
			ProcessName: "bash", ImagePath: "/bin/bash", Username: "root",
			CommandLine: "bash -c id", Pid: 10, Ppid: 1,
			Action: v1.ProcessEvent_PROCESS_ACTION_CREATE,
		}}},
		{Type: v1.EventType_EVENT_TYPE_FILE, Payload: &v1.Event_File{File: &v1.FileEvent{
			Path: "/etc/passwd", ProcessName: "vim", Pid: 11, Username: "root",
			Action: v1.FileEvent_FILE_ACTION_MODIFY,
		}}},
		{Type: v1.EventType_EVENT_TYPE_NETWORK, Payload: &v1.Event_Network{Network: &v1.NetworkEvent{
			SrcIp: "10.0.0.1", DstIp: "203.0.113.5", DstPort: 443, Protocol: "tcp",
			BytesSent: 4096, BytesRecv: 8192, ProcessName: "curl", Pid: 12, Username: "ubuntu",
		}}},
		{Type: v1.EventType_EVENT_TYPE_DNS, Payload: &v1.Event_Dns{Dns: &v1.DnsEvent{
			Query: "example.com", QueryType: "A", ProcessName: "curl", Pid: 13, Username: "ubuntu",
		}}},
		{Type: v1.EventType_EVENT_TYPE_AUTH, Payload: &v1.Event_Auth{Auth: &v1.AuthEvent{
			Username: "administrator", LogonType: "10", SourceIp: "10.0.0.9",
			Action: v1.AuthEvent_AUTH_ACTION_FAILED,
		}}},
	}

	produced := map[string]bool{}
	for _, e := range events {
		var m map[string]interface{}
		if err := json.Unmarshal(normalizeEventData(e), &m); err != nil {
			t.Fatalf("%v の normalizeEventData 出力が JSON として読めません: %v", e.GetType(), err)
		}
		for k := range m {
			produced[k] = true
		}
	}

	// proto 化されていない、エージェントの JSON をそのまま通す種別
	// (wmi_activity など) からしか来ないフィールド。
	//
	// **除外リストは自分自身を検査する。** proto 側にその名前が生えたら
	// 下のループが「除外から外せ」と落ちるので、リストが黙って古くならない。
	passThroughOnly := map[string]string{
		"user": "wmi_activity のペイロードにのみ存在する。" +
			"proto の各種別は username を使う",
	}

	var missing []string
	for _, f := range detection.UEBASampledFields {
		if produced[f] {
			if why, ok := passThroughOnly[f]; ok {
				t.Errorf("%q は proto 種別からも出るようになりました (%s)。"+
					"passThroughOnly から外してください", f, why)
			}
			continue
		}
		if _, ok := passThroughOnly[f]; ok {
			continue
		}
		missing = append(missing, f)
	}
	if len(missing) > 0 {
		keys := make([]string, 0, len(produced))
		for k := range produced {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		sort.Strings(missing)
		t.Fatalf("UEBA が見ているのに ingestion が出さないフィールド: %v\n"+
			"実際に出るキー: %v", missing, keys)
	}
}

// username が空のときは**キーごと出さない**こと。
//
// ★ 空文字を入れてはいけない。検知側 (detection の checkUEBAAnomaly) は
// username の有無で「誰の振る舞いか分かるイベントか」を判定する。空文字を
// 入れると「不明」ではなく **「空文字という名前の利用者」** として扱われ、
// 全端末・全プロセスの file/network/dns が1人の架空の利用者に合流する。
// ベースラインはその合流した分布になり、実在の利用者の異常は薄まって消える。
//
// 取れない経路は実在する: Linux の inotify フォールバックは「誰が触ったか」を
// 報告しないし、Linux の DNS は AF_PACKET なのでプロセスすら見えない。
func TestIngestionOmitsEmptyUsername(t *testing.T) {
	cases := []struct {
		name string
		evt  *v1.Event
	}{
		{"file (username 未設定)", &v1.Event{
			Type:    v1.EventType_EVENT_TYPE_FILE,
			Payload: &v1.Event_File{File: &v1.FileEvent{Path: "/tmp/x", Pid: 1}},
		}},
		{"network (username 未設定)", &v1.Event{
			Type:    v1.EventType_EVENT_TYPE_NETWORK,
			Payload: &v1.Event_Network{Network: &v1.NetworkEvent{DstIp: "1.2.3.4", Pid: 2}},
		}},
		{"dns (Linux は常にこれ)", &v1.Event{
			Type:    v1.EventType_EVENT_TYPE_DNS,
			Payload: &v1.Event_Dns{Dns: &v1.DnsEvent{Query: "a.example", Pid: 3}},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var m map[string]interface{}
			if err := json.Unmarshal(normalizeEventData(c.evt), &m); err != nil {
				t.Fatalf("JSON として読めません: %v", err)
			}
			if v, ok := m["username"]; ok {
				t.Errorf("username キーが出ています (値 %#v)。"+
					"取れないときはキーごと出さないこと —— 空文字は"+
					"「不明」ではなく「空という名の利用者」として数えられます", v)
			}
		})
	}
}
