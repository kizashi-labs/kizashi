package ingestion

import (
	"testing"

	"google.golang.org/grpc/metadata"
)

func TestHeartbeatMDPrefersBinaryKey(t *testing.T) {
	md := metadata.Pairs(
		"x-telemetry-detail-bin", "memscan=failed(開けなかったプロセス 12 件)",
		"x-telemetry-mode", "failed",
	)
	if got := heartbeatMD(md, "x-telemetry-detail"); got != "memscan=failed(開けなかったプロセス 12 件)" {
		t.Fatalf("-bin の値を読んでいません: %q", got)
	}
	if got := heartbeatMD(md, "x-telemetry-mode"); got != "failed" {
		t.Fatalf("素のキーを読んでいません（古い端末）: %q", got)
	}
	if got := heartbeatMD(md, "x-os-type"); got != "" {
		t.Fatalf("無いキーで %q", got)
	}
}
