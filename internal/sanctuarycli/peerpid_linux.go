//go:build linux

package sanctuarycli

import (
	"errors"
	"net"
	"syscall"
)

// socketPeerPID returns the PID of the process that accepted conn
// (SO_PEERCRED).
func socketPeerPID(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	if cred == nil || cred.Pid <= 0 {
		return 0, errors.New("peer_pid_unavailable")
	}
	return int(cred.Pid), nil
}
