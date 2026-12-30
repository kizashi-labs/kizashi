import { it, expect } from 'vitest'
import { getConfig } from '@testing-library/react'

// tests/setup.ts の設定が、個々の試験ファイルから見ても効いていること。
// 外れると既定の 1 秒に戻り、混んだ PC でだけ落ちる試験が戻ってくる。
it('findBy・waitFor は 10 秒まで待つ', () => {
  expect(getConfig().asyncUtilTimeout).toBeGreaterThanOrEqual(10_000)
})
