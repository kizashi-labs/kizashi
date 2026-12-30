//go:build linux

package main

// resolverSearchDomains は glibc のリゾルバが名前の後ろに付ける検索ドメイン。
// 起動時に 1 回だけ読む。読めなければ nil。
func resolverSearchDomains() []string { return readResolvSearch("/etc/resolv.conf") }
