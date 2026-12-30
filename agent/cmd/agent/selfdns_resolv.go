package main

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// readResolvSearch は resolv.conf の形式のファイルから検索ドメインを読む。
// 読めなければ nil（＝何も足さない。今までと同じ挙動）。
func readResolvSearch(path string) []string {
	fh, err := os.Open(path) // #nosec G304 -- 固定のパス（/etc/resolv.conf）か試験の一時ファイル
	if err != nil {
		return nil
	}
	defer fh.Close()
	return parseResolvSearch(fh)
}

// parseResolvSearch は `search` / `domain` 行から検索ドメインを取り出す。
// glibc と同じく、2 つは互いに上書きし合い、**最後に現れた行**が効く。
// ルート（"."）と空は捨てる。
func parseResolvSearch(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "search":
			out = cleanSearchDomains(fields[1:])
		case "domain":
			out = cleanSearchDomains(fields[1:2])
		}
	}
	return out
}

func cleanSearchDomains(in []string) []string {
	var out []string
	for _, d := range in {
		if d = normalizeDNSName(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}
