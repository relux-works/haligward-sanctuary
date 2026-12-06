//go:build darwin

package sanctuarycli

import (
	"net"

	"github.com/relux-works/haligward-sanctuary/internal/localipc"
)

// socketPeerPID returns the PID of the process that accepted conn
// (LOCAL_PEERPID).
func socketPeerPID(conn *net.UnixConn) (int, error) {
	_, pid, err := localipc.PeerIdentity(conn)
	return pid, err
}
