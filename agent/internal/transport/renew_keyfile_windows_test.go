//go:build windows

package transport

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/keyfile/keyfiletest"
)

// 証明書の更新で書き直した鍵（PKCS#8）を、置き場所の ACL を継承して Users が
// 読めないこと。更新は登録とは別に鍵を書く経路で、ここも 0600 だけでは Windows で
// 何も絞れていなかった。
func TestRenewCertificate_KeyIsPrivateInUsersReadableDir(t *testing.T) {
	p := newEnrollPKI(t)
	keyfiletest.MakeUsersReadable(t, p.dir)
	_, port := startFakeIngestion(t, p)
	c := enrollTestClient(p, port, p.agentCert, p.agentKey)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := c.RenewCertificate(ctx, "one-time-token"); err != nil {
		t.Fatal(err)
	}
	keyfiletest.AssertPrivate(t, p.agentKey)
}
