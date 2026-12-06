package launchspec

import _ "unsafe"

// Darwin exposes openat to the standard library via this linknamed libc
// wrapper. syscall.Openat is only exported on Linux.
//
//go:linkname openat syscall.openat
func openat(dirfd int, name string, flags int, mode uint32) (int, error)
