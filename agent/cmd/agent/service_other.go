//go:build !windows

package main

func startWindowsServiceIfNeeded(_ func()) error { return nil }
