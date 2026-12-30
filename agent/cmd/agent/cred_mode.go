package main

// ptraceModeAttach は PTRACE_MODE_ATTACH（include/linux/ptrace.h）。
//
// LSM の ptrace_access_check は ptrace_may_access のたびに呼ばれる。カーネルは
// /proc/<pid>/{stat,status,cmdline,exe,environ} を読むときにも同じ関数を
// PTRACE_MODE_READ で呼ぶので、フックはメモリを読まないアクセスでも鳴る。
// **他のプロセスのメモリを読む手段（process_vm_readv、open("/proc/<pid>/mem")、
// PTRACE_ATTACH）は、どれも ATTACH を要る。**
//
// 実測 (2026-11-02, RHEL 10.1 の検証端末, 強制版 1.4.34): 11.5 時間の
// 「プロセスメモリアクセスを検知」WARN 263 件は、すべて ATTACH を含まなかった
// （NetworkManager → nm-cloud-setup が mode 0xd = READ|NOAUDIT|FSCREDS で 139 件、
// fwupd・systemd --user の起動準備が 0x9 = READ|FSCREDS）。サーバ側
// （server/internal/detection/engine.go の ptraceModeIsAttach）も同じ線で
// アラートを止めている。
const ptraceModeAttach = 0x02

// credAccessIsAttach は、mode がメモリを読める種類のアクセスかどうか。
func credAccessIsAttach(mode uint32) bool { return mode&ptraceModeAttach != 0 }
