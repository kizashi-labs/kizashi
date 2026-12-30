package cert

import (
	"fmt"
	"net"
	"strings"
)

// ParseTLSHosts reads INGESTION_TLS_HOSTS: comma-separated DNS names and IP
// addresses, exactly as agents put them in SERVER_URL.
//
// ingestion（サーバ証明書を依頼する側）と api（署名する側。依頼された SAN が
// ここに無ければ断る）が**同じ規則で読む**ために cert に置いている。規則が
// ずれると、ingestion が正しく依頼した名前を api が断るか、その逆になる。
//
// **書式の取り違えは起動時に止める**（レビュー #1291 の 12）。以前は各項目を
// そのまま SAN に入れていたので、`edr.example.com:9091` や `[::1]` は IP でも
// 正しい DNS 名でもない名前として証明書に載り、エージェントのホスト名検証で
// 落ちた。安全側に倒れはするが、ingestion は正常に起動したように見え、端末の
// ログには「証明書が合わない」としか出ない。
//
//   - `[::1]` の角括弧は外す（URL の書き方）。
//   - ポート（`host:9091`、`[::1]:9091`）とスキーム（`https://`）は受け付けない。
//     ingestion のポートは GRPC_PORT で決まり、証明書には関係しない。
//   - DNS 名は英数字とハイフンのラベル（先頭の `*.` は可）で、小文字に揃える
//     （TLS のホスト名照合は大文字小文字を区別しない）。
func ParseTLSHosts(s string) ([]string, error) {
	var out, bad []string
	for _, raw := range strings.Split(s, ",") {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		host, why := normalizeTLSHost(h)
		if why != "" {
			bad = append(bad, fmt.Sprintf("%q（%s）", h, why))
			continue
		}
		out = append(out, host)
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("INGESTION_TLS_HOSTS に証明書へ入れられない項目があります: %s。"+
			"エージェントの SERVER_URL のホスト部（ホスト名か IP、ポートとスキームは付けない）を"+
			"カンマ区切りで書いてください", strings.Join(bad, ", "))
	}
	return out, nil
}

func normalizeTLSHost(h string) (string, string) {
	if strings.Contains(h, "://") {
		return "", "スキームは付けない"
	}
	if strings.HasPrefix(h, "[") {
		end := strings.Index(h, "]")
		if end < 0 {
			return "", "角括弧が閉じていない"
		}
		if end != len(h)-1 {
			return "", "ポートは付けない"
		}
		ip := net.ParseIP(h[1:end])
		if ip == nil || ip.To4() != nil {
			return "", "角括弧の中が IPv6 アドレスではない"
		}
		return ip.String(), ""
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), ""
	}
	if strings.Contains(h, ":") {
		return "", "ポートは付けない"
	}
	name := strings.ToLower(strings.TrimSuffix(h, "."))
	if len(name) > 253 {
		return "", "長すぎる"
	}
	labels := strings.Split(name, ".")
	for i, l := range labels {
		if i == 0 && l == "*" && len(labels) > 2 {
			continue
		}
		if !validDNSLabel(l) {
			return "", "DNS 名として正しくない"
		}
	}
	return name, ""
}

func validDNSLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range l {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
