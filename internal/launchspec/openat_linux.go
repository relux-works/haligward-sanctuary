package launchspec

import "syscall"

func openat(dirfd int, name string, flags int, mode uint32) (int, error) {
	return syscall.Openat(dirfd, name, flags, mode)
}
