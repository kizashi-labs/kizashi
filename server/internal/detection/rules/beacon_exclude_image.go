package rules

import (
	"log/slog"
	"os"
	"path"
	"strings"
)

// ビーコン検知の「接続元プロセス」除外。
//
// 2026-10-23 に検証EC2 で実測: 残っていた C2 ビーコン誤検知（52.195.x:443 宛て）は
// **全 4 台とも AWS SSM エージェント（ssm-agent-worker）の制御チャネル**だった。
// SSM は数十秒〜数分おきに同じ宛先へ定期的に繋ぎ直す —— ビーコン検知器の定義
// そのもので、宛先（AWS の公開アドレス、変わる）では外せない。
//
// ★**判定は実行ファイルのフルパスだけで行い、プロセス名では絶対に外さない。**
// Linux の process_name は comm（16 文字まで・プロセス自身が prctl で書き換えられる）
// なので、`ssm-agent-worker` を名乗るだけの実装に検知を素通りさせることになる。
// image_path は 1.4.32 以降の agent が付ける。**付いていない（古い agent・解決に
// 失敗した）イベントは除外しない** —— 判定できないものを安全側と読まない。
//
// 置き場所は決まっている:
//   - Windows:   C:\Program Files\Amazon\SSM\<bin>.exe （大文字小文字を区別しない）
//   - Linux snap: /snap/amazon-ssm-agent/<リビジョン>/<bin> （Ubuntu の既定）
//   - Linux RPM/DEB: /usr/bin/<bin> （Amazon Linux・RHEL）
// 環境ごとの追加は beaconExcludeImagesEnv で（同じ書式のパターン）。

// beaconExcludeImagesEnv — 追加で除外する実行ファイルのパスパターン（カンマ区切り、
// path.Match の書式。`*` はディレクトリ区切りを跨がない）。
const beaconExcludeImagesEnv = "EDR_BEACON_EXCLUDE_IMAGES"

var ssmAgentBinaries = []string{
	"amazon-ssm-agent",
	"ssm-agent-worker",
	"ssm-document-worker",
	"ssm-session-worker",
}

// defaultBeaconExcludedImages — 既定で外す実行ファイルのパターン。
func defaultBeaconExcludedImages() []string {
	var out []string
	for _, b := range ssmAgentBinaries {
		out = append(out,
			`C:\Program Files\Amazon\SSM\`+b+`.exe`,
			"/snap/amazon-ssm-agent/*/"+b,
			"/usr/bin/"+b,
		)
	}
	return out
}

// beaconExcludedImages は既定のパターンに環境変数の分を足して返す。
func beaconExcludedImages() []string {
	out := defaultBeaconExcludedImages()
	return append(out, parseBeaconExcludeImages(os.Getenv(beaconExcludeImagesEnv))...)
}

// parseBeaconExcludeImages は環境変数の値をパターンの並びとして解釈する。
// **フルパスでない項目は捨てずに警告して無視する。** `ssm-agent-worker` のような
// 名前だけの指定を受け付けると、プロセス名で外すのと同じ穴になる。
func parseBeaconExcludeImages(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if isAbsImagePattern(s) {
			// 書式の誤りはここで見つけておく（path.Match は照合時にしか言わない）。
			if _, err := path.Match(normalizeImagePath(s), ""); err == nil {
				out = append(out, s)
			} else {
				slog.Warn("ビーコン除外の実行ファイルパターンを解釈できませんでした。この項目は無視します",
					"env", beaconExcludeImagesEnv, "value", s, "error", err)
			}
		} else {
			slog.Warn("ビーコン除外の実行ファイルはフルパスで指定してください。この項目は無視します",
				"env", beaconExcludeImagesEnv, "value", s)
		}
	}
	return out
}

// isAbsImagePattern — `/` 始まり（Unix）か `X:\` / `X:/` 始まり（Windows）か。
func isAbsImagePattern(s string) bool {
	if strings.HasPrefix(s, "/") {
		return true
	}
	return isWindowsDrivePath(s)
}

func isWindowsDrivePath(s string) bool {
	return len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') &&
		((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))
}

// normalizeImagePath — Windows のパスは区切りを `/` に揃えて小文字にする
// （Windows のファイルシステムは大文字小文字を区別しない）。Unix はそのまま。
func normalizeImagePath(p string) string {
	if isWindowsDrivePath(p) {
		return strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	}
	return p
}

// beaconImageExcluded は実行ファイルのパスがパターンのどれかに一致するかを返す。
// 空（image_path が無い）は除外しない。
func beaconImageExcluded(imagePath string, patterns []string) bool {
	if imagePath == "" || !isAbsImagePattern(imagePath) {
		return false
	}
	img := normalizeImagePath(imagePath)
	for _, p := range patterns {
		if ok, err := path.Match(normalizeImagePath(p), img); err == nil && ok {
			return true
		}
	}
	return false
}

// beaconImagePath はネットワークイベントから接続元の実行ファイルのパスを取り出す。
// **process_name は見ない**（上の注記）。
func beaconImagePath(flatMap map[string]interface{}) string {
	for _, k := range []string{"image_path", "imagePath", "Image"} {
		if v, ok := flatMap[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// beaconCounts は、このネットワークイベントをビーコン判定の窓に数えるかを返す。
// DNS リゾルバ宛て（rule_engine.go の注記）、決まった置き場所の SSM エージェント
// からの接続、受信（inbound）の通信は数えない。
func (e *RuleEngine) beaconCounts(flatMap map[string]interface{}) bool {
	return !beaconInbound(flatMap) && !beaconDstIsDNS(flatMap) && !e.beacon.ImageExcluded(beaconImagePath(flatMap))
}

// beaconInbound は、エージェントが受信と明示した通信かを返す。
//
// **受信の dst_ip は自分自身**なので、数えると「自分への定期通信」になる。
// 実測 (2026-11-04, 検証EC2): WIN-ENDPOINT-01 で「10.0.12.193（自分の IP）への
// ビーコン」が鳴った。dst_ip が自分になっているイベントは 24 時間で 900 件近く、
// すべて direction=inbound の UDP —— VPC リゾルバ（10.0.0.2:53）・Amazon Time Sync
// （169.254.169.123:123）・DHCP（10.0.0.1:67）からの**応答**だった。DNS の除外は
// 宛先ポート 53 で見るので、送信元ポートが 53 の応答はすり抜けていた。
//
// ビーコンは「こちらから繋ぎに行く」通信の性質なので、受信は検知器の対象外。
// **向きを載せないイベントはこれまでどおり数える**（判定できないものを安全側と読まない）。
func beaconInbound(flatMap map[string]interface{}) bool {
	for _, k := range []string{"direction", "Direction"} {
		if v, ok := flatMap[k].(string); ok && v != "" {
			return strings.EqualFold(strings.TrimSpace(v), "inbound")
		}
	}
	return false
}
