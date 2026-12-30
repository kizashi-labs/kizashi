package logging

import "io"

// BestEffort writes to every sub-writer and ignores individual failures.
//
// **io.MultiWriter は使えません。** MultiWriter は最初のエラーで中断し、
// 残りの書き先には一切書きません。**Windows サービスとして動くと os.Stdout は
// 無効なハンドルなので、そこで止まってファイルには何も書かれません。**
//
// 2026-09-01 に実際に踏みました。watchdog のログを io.MultiWriter(os.Stdout, file)
// で組んだところ、端末上には `watchdog.log` が**存在し、サイズは 0** という状態に
// なりました。**ファイルがあるので、設定できているように見えます** —— 中身が
// 無いことに気づくのは、それを読もうとした時です。
//
// agent 側は同じ罠を cmd/agent の bestEffortWriter で避けていました。**同じ
// 判断を2度書くと、片方だけ直る**ので、ここに置いて両方から使います。
type BestEffort struct {
	Writers []io.Writer
}

// Write always reports success for the full buffer: ログが書けないことで
// エージェント本体を止めはしません。
func (b *BestEffort) Write(p []byte) (int, error) {
	for _, w := range b.Writers {
		_, _ = w.Write(p)
	}
	return len(p), nil
}
