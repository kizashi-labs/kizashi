#!/usr/bin/env python3
"""端末へのコマンドが、ingestion の再起動と Send の失敗で消えないこと（見直し B11）。

対象:
  server/internal/ingestion/handler.go
  server/internal/ingestion/command_queue.go（掃除の失敗の報告だけ）
  server/cmd/ingestion/main.go

端末へのコマンドはメモリのキューにしか無く、api → ingestion の中継は
**積んだ時点で JetStream に Ack** していました。送る側は `Dequeue` で空に
してから送るので、Send が失敗すると**その 1 件と後ろの全部**が消え、
ingestion を再起動すると JetStream にもメモリにも残りませんでした。
いまは DB の送り箱（agent_command_queue）に書いてから Ack し、Send が
成功した行にだけ sent_at を付けます。

置いていない変異:

  送り箱の SQL（`sent_at IS NULL`・借りの条件・先の行を飛ばさない・
  借りの印・ACK で送り済みにする・期限切れを数える）への変異は置いていません。殺す検査
  （`command_queue_db_test.go`）は TEST_DATABASE_URL が無いと skip するので、
  このハーネスでは SURVIVED と区別できません。DB を付けて手で回すと
  7 つとも赤になることを確かめてあります（2026-12-20）。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

IH = 'server/internal/ingestion/handler.go'
CQ = 'server/internal/ingestion/command_queue.go'
MAIN = 'server/cmd/ingestion/main.go'

ING_CASES = [
    (IH, '\t\t\ts.commander.Release(ctx, agentID, cmds[i:])\n', '',
     '**Send の失敗で、その 1 件と後ろが消える**（元の実装）'),
    (IH, '\t\t\ts.commander.Acked(ctx, agentID, ack.GetCommandId())\n',
         '\t\t\t_ = ack\n',
     '端末の ACK が送り箱に届かない（ACK 済みの行が送り直され得る）'),
    (IH, '\t\t_ = s.commander.Sent(ctx, agentID, cmd) // 失敗は Sent が数えて残す\n', '',
     '送ったことを記録しない（借りの期限の後に二重に送る）'),
    (IH, '\t\tif herr != nil || !held {\n', '\t\tif herr != nil {\n',
     '送る直前に借りが切れていても送る（別の者が借り直した行を二重に送る）'),
    (CQ, '''					tick.FailComponent(ctx, commandQueuePruneWorker, err,
						"コマンドの送り箱を掃除できませんでした")
''',
         '''					slog.Warn("コマンドの送り箱を掃除できませんでした", "error", err)
''',
     '掃除に失敗した回を成功として刻む（元の実装はログだけ）'),
]

MAIN_CASES = [
    (MAIN, '''		err := relay()
		if err == nil {''',
           '''		err := relay()
		if err == nil || err != nil {''',
     '**送り箱に書けなくても Ack する**（元の実装。再起動で消える）'),
    (MAIN, '''		slog.Warn("NATS bridge: 送り箱に書けませんでした（書けるまで後ろの通ごと待ちます）", "subject", subject, "error", err)
		return err''',
           '''		slog.Warn("NATS bridge: 送り箱に書けませんでした（書けるまで後ろの通ごと待ちます）", "subject", subject, "error", err)
		return nil''',
     '書けなかったことを呼び手に返さない（Ack される）'),
    (MAIN, '\tif fromMessage != "" {\n\t\treturn fromMessage\n\t}\n', '',
     '送り直された通に別の ID を振る（同じコマンドが 2 件積まれ、2 回実行される）'),
]

CASES = ING_CASES + MAIN_CASES

ING_HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run',
         'TestSendFailureKeepsTheCommandAndWhatFollows|TestAcksReachTheOutboxEvenWithoutAPool|'
         'TestUnconvertibleCommandIsDiscardedNotRequeued|TestLostLeaseStopsTheBatchWithoutSending|'
         'TestPruneFailureIsNotRecordedAsSuccess',
         './internal/ingestion/'],
    cwd='server',
)

MAIN_HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run',
         'TestRelayNaksWhenTheOutboxCannotBeWritten|TestRelayRetriesInPlaceUntilWritten|'
         'TestRelayIDFromTheSameMessageIsStable',
         './cmd/ingestion/'],
    cwd='server',
)

if __name__ == '__main__':
    rc = ING_HARNESS.run(ING_CASES)
    rc |= MAIN_HARNESS.run(MAIN_CASES)
    sys.exit(rc)
