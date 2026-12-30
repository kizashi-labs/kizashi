package detection

import (
	"context"
	"sync"
	"time"
)

// NewCachedTenantResolver は端末→テナントの引き手に有効期限つきの控えを付ける。
//
// IOC の照合はイベント 1 件ごとに走るので、毎回 agents を引くと DB の往復がイベント数
// だけ増える。端末のテナントはまず変わらないので、ttl のあいだ控えを使う（テナントを
// 移した端末は最大 ttl のあいだ古いテナントで照合される）。引けなかった結果は控えない。
func NewCachedTenantResolver(lookup TenantResolver, ttl time.Duration) TenantResolver {
	type entry struct {
		tenant string
		until  time.Time
	}
	var (
		mu    sync.Mutex
		cache = map[string]entry{}
	)
	return func(ctx context.Context, agentID string) (string, error) {
		now := time.Now()
		mu.Lock()
		if e, ok := cache[agentID]; ok && now.Before(e.until) {
			mu.Unlock()
			return e.tenant, nil
		}
		mu.Unlock()
		tenant, err := lookup(ctx, agentID)
		if err != nil {
			return "", err
		}
		mu.Lock()
		if len(cache) > 100000 { // 端末数より十分大きい。万一の膨張だけを防ぐ
			cache = map[string]entry{}
		}
		cache[agentID] = entry{tenant: tenant, until: now.Add(ttl)}
		mu.Unlock()
		return tenant, nil
	}
}
