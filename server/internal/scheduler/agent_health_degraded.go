package scheduler

import (
	"regexp"
	"strings"
)

// 端末が送る telemetry_detail（`telemetry.String()` の形）を、センサーごとに読む。
//
//	memscan=failed(開けなかったプロセス 12 件 / 列挙 113 件) process=ebpf
//
// ★**以前は telemetry_mode = 'poll' しか見ていなかった（P1-22 項目 6）。**
// Windows の ETW センサーが立てる 'failed' はサーバに届いていたのに、
// 劣化アラートは 8 月 14 日を最後に 1 件も出ていない。#1944 で ETW の
// 見張りを 6 本に広げても、このままでは誰にも見えなかった。
var telemetryDetailToken = regexp.MustCompile(`([A-Za-z0-9_\-]+)=(ebpf|poll|off|failed|ok)(?:\(([^)]*)\))?`)

type degradedSensor struct {
	Sensor string
	Mode   string
	Reason string
}

// legacyMemscanProtected は、旧版（1.4.44 以前）の memscan が保護プロセス
// （PPL）まで「開けなかった」と数えて立てた failed かどうか。
//
// 実測（2026-11-16、ENDPOINT-01 に SYSTEM で問い合わせ）: 開けなかった 12 件は
// **12 件すべて保護プロセス**で、OS の設計どおり SYSTEM でも開けない。
// これで **Windows の端末は全台が恒常的に failed** だった。新しい版は保護
// プロセスを数えず、文言も「保護されていないのに開けなかった…」に変えた
// （agent/internal/collector/memory_scan.go）ので、旧い文言だけを読み飛ばす。
// 端末が新しい版に揃えば、この分岐は何も当たらなくなる。
//
// ★**切り分けは文言に依っている。** 新版 agent の文言がこの接頭辞で
// 始まるように直されると、**本物の死角が黙って読み飛ばされる**（鳴らない
// 側に倒れるので誰も気づかない）。`legacy_memscan_wording_test.go` が
// agent のソースを読み、どの文字列リテラルもこの接頭辞で始まらないことを
// 確かめる。
func legacyMemscanProtected(s degradedSensor) bool {
	return s.Sensor == "memscan" && s.Mode == "failed" &&
		strings.HasPrefix(s.Reason, legacyMemscanReasonPrefix)
}

// legacyMemscanReasonPrefix は 1.4.44 以前の memscan が送った文言の頭。
const legacyMemscanReasonPrefix = "開けなかったプロセス "

// degradedFromDetail は、警報に値する劣化（poll / failed）のセンサーを返す。
//
// alert が false になるのは、劣化が無いとき、または劣化が旧版 memscan の
// 保護プロセスだけのとき。**detail が読めない・空のときは鳴らす** ——
// 集約値が劣化を言っているのに理由が読めないことを「健全」に倒さない。
func degradedFromDetail(mode, detail string) (sensors []degradedSensor, alert bool) {
	if mode != "poll" && mode != "failed" {
		return nil, false
	}
	matches := telemetryDetailToken.FindAllStringSubmatch(detail, -1)
	if len(matches) == 0 {
		return nil, true
	}
	for _, m := range matches {
		s := degradedSensor{Sensor: m[1], Mode: m[2], Reason: m[3]}
		if s.Mode != "poll" && s.Mode != "failed" {
			continue
		}
		if legacyMemscanProtected(s) {
			continue
		}
		sensors = append(sensors, s)
	}
	return sensors, len(sensors) > 0
}

// degradedDescription は警報の本文を作る。poll（Linux の eBPF からの降格）と
// failed（起動できない・ETW の配送が止まった）で、見えなくなるものが違う。
func degradedDescription(sensors []degradedSensor, detail string) string {
	var poll, failed []string
	for _, s := range sensors {
		item := s.Sensor
		if s.Reason != "" {
			item += "（" + s.Reason + "）"
		}
		if s.Mode == "poll" {
			poll = append(poll, item)
		} else {
			failed = append(failed, item)
		}
	}
	var b strings.Builder
	if len(failed) > 0 {
		b.WriteString("起動できていない、または配送が止まったセンサーがあります。その面は監視されていません: ")
		b.WriteString(strings.Join(failed, "、"))
		b.WriteString("。Windows の ETW なら `logman query -ets` で Running でも配送が止まっていることがあります。")
	}
	if len(poll) > 0 {
		if b.Len() > 0 {
			b.WriteString(" ")
		}
		b.WriteString("エージェントのセンサーが eBPF からユーザ空間ポーリングに降格しています: ")
		b.WriteString(strings.Join(poll, "、"))
		b.WriteString("。閉じたポートへの接続(ポートスキャン T1046)が観測できず、ファイルイベントには" +
			"プロセス帰属が付かないため、ランサムウェア検知もプロセスを特定できません。" +
			"対処はエージェントの再ビルド/再配備（-tags ebpf の有無ではなく、" +
			"該当機能を含むリビジョンでビルドされているかを確認すること）と、" +
			"bpftool link show での attach 確認。")
	}
	if b.Len() == 0 {
		b.WriteString("エージェントがセンサーの劣化を報告していますが、内訳を読めませんでした。")
	}
	// 端末が送った内訳もそのまま付ける。上の要約で落とした項目
	// （旧版 memscan など）も、読む人には見えるようにする。
	if detail != "" {
		b.WriteString(" センサー別: " + detail + "。")
	}
	return b.String()
}
