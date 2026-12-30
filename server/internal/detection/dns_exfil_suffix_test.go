package detection

import (
	"strings"
	"testing"
)

// The false positives this change exists to remove. Both are AWS agent traffic
// observed on a live Windows endpoint (2026-08-05); the second one was the C2
// axis that escalated a benign Amazon Inspector run to a severity-10 correlation
// and auto-isolated the host.
func TestAnalyzeDNSQueryAcceptsAWSServiceEndpoints(t *testing.T) {
	benign := []string{
		"inspector2-oval-prod-ap-northeast-1.s3.dualstack.ap-northeast-1.amazonaws.com",
		"aws-ssm-document-attachments-ap-northeast-1.s3.ap-northeast-1.amazonaws.com",
		"my-company-backups.s3.amazonaws.com",
		"ssmmessages.ap-northeast-1.amazonaws.com",
		"ec2messages.ap-northeast-1.amazonaws.com",
		"settings-win.data.microsoft.com",
		"myaccount.blob.core.windows.net",
		"release-artifacts-bucket.storage.googleapis.com",
	}
	for _, q := range benign {
		if v := AnalyzeDNSQuery(q); v.Suspicious {
			t.Errorf("良性を検知した: %s (score=%d, %s)", q, v.Score, strings.Join(v.Reasons, ", "))
		}
	}
}

// The property that makes the change safe: dropping the service suffix from the
// payload must not let an encoded chunk hide behind it. The bucket-name label is
// still scored, so exfil dressed as an S3 bucket still fires.
func TestAnalyzeDNSQueryStillCatchesExfilBehindAServiceSuffix(t *testing.T) {
	malicious := []string{
		"mfzg63tbm5sw4ylsmvxgg33nmfzg63tbm5sw4yls.s3.ap-northeast-1.amazonaws.com",
		"kzrxk3tdnfxgs3ldnbxxezlsmvxgg33n.kzrxk3tdnfxgs3ldnbxxezlsmvxgg33n.t.evil.com",
		"nbswy3dpfqqho33snrscc.mzxw6ytboi.mfrggzdfmztwq2lk.tunnel.attacker.net",
	}
	for _, q := range malicious {
		if v := AnalyzeDNSQuery(q); !v.Suspicious {
			t.Errorf("悪性を見逃した: %s (score=%d, %s)", q, v.Score, strings.Join(v.Reasons, ", "))
		}
	}
}

// A long label only counts as an encoded chunk when it looks encoded. Hyphenated
// words are how cloud buckets are named; base32 is how payloads are carried.
func TestLongLabelSignalRequiresEncodedLooking(t *testing.T) {
	words := AnalyzeDNSQuery("aws-ssm-document-attachments-ap-northeast-1.s3.ap-northeast-1.amazonaws.com")
	for _, r := range words.Reasons {
		if strings.Contains(r, "label >40") {
			t.Errorf("ハイフン区切りの語に符号化ラベルとして加点した: %v", words.Reasons)
		}
	}

	encoded := AnalyzeDNSQuery("mfzg63tbm5sw4ylsmvxgg33nmfzg63tbm5sw4ylsmvxgg33n.s3.ap-northeast-1.amazonaws.com")
	var got bool
	for _, r := range encoded.Reasons {
		if strings.Contains(r, "label >40") {
			got = true
		}
	}
	if !got {
		t.Errorf("符号化された長ラベルに加点していない: %v", encoded.Reasons)
	}
}

func TestExfilPayloadLabels(t *testing.T) {
	cases := []struct {
		q    string
		want []string
	}{
		{"inspector2-oval-prod-ap-northeast-1.s3.dualstack.ap-northeast-1.amazonaws.com",
			[]string{"inspector2-oval-prod-ap-northeast-1"}},
		{"bucket.s3.ap-northeast-1.amazonaws.com", []string{"bucket"}},
		{"a.b.bucket.s3.amazonaws.com", []string{"a", "b", "bucket"}},
		{"acct.blob.core.windows.net", []string{"acct"}},
		// 未知のサフィックスは従来どおり末尾2ラベルを落とす
		{"a.b.example.com", []string{"a", "b"}},
		{"example.com", nil},
		// サービスサフィックス規則は payload が残る場合のみ適用する。
		// s3.amazonaws.com 自体は汎用フォールバック（末尾2ラベル落とし）で扱われる。
		{"s3.amazonaws.com", []string{"s3"}},
	}
	for _, c := range cases {
		got := exfilPayloadLabels(c.q)
		if strings.Join(got, ".") != strings.Join(c.want, ".") {
			t.Errorf("%s: got %v, want %v", c.q, got, c.want)
		}
	}
}

// A region label must not be matched by anything else, and a longer suffix must
// win over a shorter one that also matches.
func TestServiceSuffixMatchingIsSpecific(t *testing.T) {
	// s3.dualstack.<region>.amazonaws.com must win over s3.*.amazonaws.com,
	// otherwise "dualstack" would be counted as payload.
	if got := exfilPayloadLabels("b.s3.dualstack.eu-west-1.amazonaws.com"); len(got) != 1 || got[0] != "b" {
		t.Errorf("最長一致になっていない: %v", got)
	}
	// A name that merely contains an "s3" label must fall back to the generic
	// two-label rule, not be treated as an AWS endpoint (which would hide the
	// attacker-chosen "s3" label from scoring).
	if got := exfilPayloadLabels("b.s3.attacker.com"); len(got) != 2 || got[0] != "b" || got[1] != "s3" {
		t.Errorf("無関係な名前にサービスサフィックスを適用した: %v", got)
	}
}

// A bucket named after the AWS account ("<words>-<12-digit account id>") is words
// and a number, not an encoded chunk. It fired sev 7 on the server and on the
// Windows measurement endpoint each time the CI live measurement used S3
// (2026-11-03). Encoded chunks dressed with hyphens must still score.
func TestAnalyzeDNSQueryAccountNamedBucket(t *testing.T) {
	for _, q := range []string{
		"edr-ci-transfer-123456789012.s3.ap-northeast-1.amazonaws.com",
		"terraform-state-123456789012-us-east-1.s3.us-east-1.amazonaws.com",
	} {
		if v := AnalyzeDNSQuery(q); v.Suspicious {
			t.Errorf("良性を検知した: %s (score=%d, %s)", q, v.Score, strings.Join(v.Reasons, ", "))
		}
	}
	for _, q := range []string{
		"nbswy3dp-eb2gqzls-muxa4tbm.orsxg5bn-nvxgo3df.t.evil.com",
	} {
		if v := AnalyzeDNSQuery(q); !v.Suspicious {
			t.Errorf("悪性を見逃した: %s (score=%d, %s)", q, v.Score, strings.Join(v.Reasons, ", "))
		}
	}
	if wordLikeLabels([]string{"nbswydpebgqzlsmuxa"}) {
		t.Error("ハイフンの無い英字だけのラベルを語とみなした（数字を引かなかった base32 を見逃す）")
	}
}

// 2026-12-26 に検証環境の 60 日分のアラートから取った名前（アカウント番号は置き換えた）。
// 正規の名前は鳴らさず、同じ期間に流した検知試験の名前は鳴り続けること。
func TestAnalyzeDNSQueryMeasuredNames(t *testing.T) {
	for _, q := range []string{
		"aws-cloudtrail-logs-123456789012-702e421a.s3.ap-northeast-1.amazonaws.com",
		"msedge.b.tlu.dl.delivery.mp.microsoft.com",
		"msedgeextensions.sf.tlu.dl.delivery.mp.microsoft.com",
		"_ldap._tcp.dc._msdcs.WORKGROUP.ap-northeast-1.ec2-utilities.amazonaws.com",
		"vs-exp-afd-prod-endpoint-e3b9a0c0h0e8d6fd.b02.azurefd.net",
	} {
		if v := AnalyzeDNSQuery(q); v.Suspicious {
			t.Errorf("良性を検知した: %s (score=%d, %s)", q, v.Score, strings.Join(v.Reasons, ", "))
		}
	}
	for _, q := range []string{
		"5gmkar6ijwpeay2yjmawo5356h6w6ygzrmu7wi2wmgn5esmi.p428b.example.com",
		"h66cblx32fvyubjjz4prq6xhvxryg2uiimllo4ybhy7vkwlg.p428.example.com",
		"mzxw6ytboi2dmnbz.gu4tqojrgezdgnbv.gy3tmnzygq3tkmrt.ojsxg5dfmfzxi.qxzkvbnmrtwpl.com",
		// 事業者の末尾に見せかけた別のドメイン
		"mzxw6ytboi2dmnbz.gu4tqojrgezdgnbv.gy3tmnzygq3tkmrt.dl.delivery.mp.microsoft.com.evil.net",
		// 既知の末尾の下でも、符号化した塊は鳴る
		"mzxw6ytboi2dmnbzgu4tqojrgezdgnbvgy3tmnzygq3tkmrt.b02.azurefd.net",
	} {
		if v := AnalyzeDNSQuery(q); !v.Suspicious {
			t.Errorf("悪性を見逃した: %s (score=%d, %s)", q, v.Score, strings.Join(v.Reasons, ", "))
		}
	}
}
