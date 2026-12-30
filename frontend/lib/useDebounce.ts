import { useEffect, useState } from 'react'

/** 入力が delay ミリ秒止まってから値を渡す。1 文字ごとにサーバへ聞かないために使う。 */
export function useDebounce<T>(value: T, delay: number): T {
  const [debounced, setDebounced] = useState(value)
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delay)
    return () => clearTimeout(t)
  }, [value, delay])
  return debounced
}
