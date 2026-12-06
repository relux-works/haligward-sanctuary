//go:build !darwin && !linux

package sanctuarycli

import (
	"errors"
	"net"
)

// socketPeerPID fails closed where no kernel peer PID is available, so a
// detached start there is never reported ready on an unverified socket.
func socketPeerPID(*net.UnixConn) (int, error) {
	return 0, errors.New("unsupported_platform")
}
