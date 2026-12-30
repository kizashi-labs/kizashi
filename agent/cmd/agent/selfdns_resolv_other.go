//go:build !linux

package main

// resolverSearchDomains は Linux 以外では何も返さない（Windows・macOS の
// 検索ドメインの付け方は実測していないので、今回は足さない）。
func resolverSearchDomains() []string { return nil }
