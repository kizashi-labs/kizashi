#!/usr/bin/env python3
"""端末のテナントを引けなかったことを「テナントが無い」と取り違えないこと（B16）。

対象:
  server/internal/ingestion/handler.go

取り込みは端末のテナントを agents 表から引き、`events.tenant_id` へ明示的に
書きます。引いた結果が "" なら列を書かず DEFAULT（既定テナント）に落ちます。

**以前は DB に聞けなかったときも "" を返して 5 分キャッシュしていました。**
接続断・時間切れが 1 回起きるだけで、その端末のイベントが 5 分間すべて
既定テナントへ書かれました（2026-12-18 の見直し B16。2 人が別々に指摘）。

いまは聞けなかったことをキャッシュせず、その通を書かずに断ります。送り直す
agent はストリームが Unavailable で閉じられて送り直し、送り直さない古い
agent の分は失った件数に数えます。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

IH = 'server/internal/ingestion/handler.go'

CASES = [
    (IH, '''		// キャッシュしない。次の通（送り直し）で引き直す。
		return "", &tenantLookupError{agentID: agentID, err: err}''',
         '''		s.tenants.Store(agentID, tenantCacheEntry{at: time.Now()})
		return "", nil''',
     '**元の実装**: 引けなかったことを空としてキャッシュし、既定テナントへ書く'),
    (IH, '''		// キャッシュしない。次の通（送り直し）で引き直す。
		return "", &tenantLookupError{agentID: agentID, err: err}''',
         '''		return "", nil''',
     'キャッシュはしないが、その通を既定テナントへ書く'),
    (IH, '''		// キャッシュしない。次の通（送り直し）で引き直す。
		return "", &tenantLookupError{agentID: agentID, err: err}''',
         '''		s.tenants.Store(agentID, tenantCacheEntry{at: time.Now()})
		return "", &tenantLookupError{agentID: agentID, err: err}''',
     '通は断るが、引けなかったことをキャッシュする（送り直しが 5 分間既定テナントへ入る）'),
    (IH, '''	tenant, err := s.resolveTenant(ctx, agentID)
	if err != nil {
		return err
	}''',
         '''	tenant, _ := s.resolveTenant(ctx, agentID)''',
     '引けなかったエラーを捨てて書く（既定テナントへ入る）'),
    (IH, '''	case errors.Is(err, pgx.ErrNoRows):''',
         '''	case err != nil && !isTransientInsertError(err):''',
     '一時的でない失敗（権限など）を「行が無い」として既定テナントへ書く'),
]

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run',
         'TestTransientTenantLookupFailureIsNotCachedNorWrittenToTheDefaultTenant|'
         'TestNonTransientTenantLookupFailureIsNotTreatedAsNoTenant|'
         'TestOldAgentTenantLookupFailureIsCountedAsLostNotWrittenToDefault|'
         'TestAgentWithoutTenantGoesToTheDefaultTenantAndIsCounted|'
         'TestEventStreamResendAfterTenantLookupFailureLandsInTheRightTenant',
         './internal/ingestion/'],
    cwd='server',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
