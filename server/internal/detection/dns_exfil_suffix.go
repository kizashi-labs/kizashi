package detection

import "strings"

// dns_exfil_suffix.go — どこまでが「攻撃者が選んだ部分」かを決める。
//
// AnalyzeDNSQuery のスコアは payload（登録可能ドメインより下のラベル）の長さ・
// エントロピー・ラベル数で決まる。その payload を「末尾2ラベルを落とした残り」と
// 近似していたため、サービスエンドポイントのラベルが payload に混入していた。
//
// 実測(WIN-ENDPOINT-01, 2026-08-05):
//
//	inspector2-oval-prod-ap-northeast-1.s3.dualstack.ap-northeast-1.amazonaws.com
//	  → payload = "inspector2-oval-prod-ap-northeast-1" + "s3" + "dualstack" + "ap-northeast-1"
//	  → 長さ60・エントロピー4.02・6ラベル → score 4（閾値3）で誤検知
//
// 攻撃者が選べるのはバケット名の1ラベルだけで、s3 / dualstack / リージョンは
// AWS が決める固定部分である。これらを payload に含めるのは、宛先サービスの名前を
// 持ち出しデータとして数えているのと同じ。
//
// これは dns_aggregate.go の co.jp 問題と同型で、あちらだけ直してこちらが
// 残っていた。
//
// 未知のサフィックスでは従来どおり末尾2ラベルを落とす。既知のものだけ精度が
// 上がる、純粋に追加的な変更になる。

// serviceEndpointSuffixes are multi-label suffixes where everything below them is
// the customer-chosen part and everything from them up is fixed by the provider.
//
// "*" matches exactly one label (a region). Entries must be listed longest-first
// so the most specific one wins — s3.dualstack.*.amazonaws.com before
// s3.*.amazonaws.com.
//
// 網羅は狙わない。ここに無いサフィックスは従来の近似に落ちるだけで、
// 「検知が甘くなる」方向には倒れない。
var serviceEndpointSuffixes = [][]string{
	{"s3", "dualstack", "*", "amazonaws", "com"},
	{"s3", "*", "amazonaws", "com"},
	{"s3-accelerate", "amazonaws", "com"},
	{"s3", "amazonaws", "com"},
	{"blob", "core", "windows", "net"},
	{"file", "core", "windows", "net"},
	{"queue", "core", "windows", "net"},
	{"table", "core", "windows", "net"},
	{"storage", "googleapis", "com"},
	{"r2", "cloudflarestorage", "com"},
	// ここから下は 2026-12-26 に検証環境で鳴った正規の名前（60 日の実測）。
	// Windows Update / Edge の配布元。名前の下側も Microsoft が決める。
	{"dl", "delivery", "mp", "microsoft", "com"},
	// EC2 が DHCP で配る検索ドメイン。Windows の _ldap._tcp… の後ろに付く。
	{"*", "ec2-utilities", "amazonaws", "com"},
	// Azure Front Door。<名前>-<ハッシュ>.<区画>.azurefd.net の区画まで固定。
	{"*", "azurefd", "net"},
}

// exfilPayloadLabels returns the labels of q that lie below its suffix — the part
// an attacker could have filled with encoded data.
//
// Returns nil when the whole name is suffix (there is nothing an attacker chose).
func exfilPayloadLabels(q string) []string {
	payload, _ := splitExfilPayload(q)
	return payload
}

// splitExfilPayload は payload のラベルと、名前の長さとして数える文字数を返す。
//
// 事業者が決める末尾は長さにも数えない。payload から外しても長さに残っていると、
// 末尾の長さだけで加点される。実測 (2026-12-26、検証サーバ): CloudTrail の保存先
// aws-cloudtrail-logs-<アカウント>-<8 桁>.s3.ap-northeast-1.amazonaws.com は、
// バケット名が 41 文字なのに、末尾を足して「52 文字超」になり、毎晩鳴っていた。
//
// 外すのは、区切り（ハイフンなど）が混じる名前だけ。英数字ばかりの塊は末尾の下でも
// 符号化したデータでありうるので、名前全体の長さのまま数える。
// 知らない末尾でも、これまでどおり名前全体の長さを返す。
func splitExfilPayload(q string) (payload []string, length int) {
	labels := strings.Split(q, ".")

	if n := matchServiceSuffix(labels); n > 0 && len(labels) > n {
		payload = labels[:len(labels)-n]
		if hexBase32Ratio(strings.Join(payload, "")) > 0.92 {
			return payload, len(q)
		}
		return payload, len(strings.Join(payload, "."))
	}

	// Fallback: the original approximation — drop domain + TLD.
	if len(labels) > 2 {
		return labels[:len(labels)-2], len(q)
	}
	return nil, len(q)
}

// matchServiceSuffix returns the label count of the longest matching service
// suffix, or 0 when none matches.
func matchServiceSuffix(labels []string) int {
	for _, suf := range serviceEndpointSuffixes {
		if len(labels) <= len(suf) {
			continue // the name would be entirely suffix; not a payload carrier
		}
		tail := labels[len(labels)-len(suf):]
		if suffixMatches(tail, suf) {
			return len(suf)
		}
	}
	return 0
}

func suffixMatches(tail, pattern []string) bool {
	for i, want := range pattern {
		if want == "*" {
			if tail[i] == "" {
				return false
			}
			continue
		}
		if tail[i] != want {
			return false
		}
	}
	return true
}
