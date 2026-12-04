//go:build darwin

package accel

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

const rttSource = "darwin_tcp_connection_info"

// tcpState reads the kernel's smoothed RTT for one connection and the bytes
// still in its send buffer. Darwin keeps no lifetime minimum RTT here, so the
// controller tracks its own.
func tcpState(c *net.TCPConn) (st kernelState) {
	raw, err := c.SyscallConn()
	if err != nil {
		return st
	}
	var info *unix.TCPConnectionInfo
	if raw.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
	}) != nil || err != nil || info == nil || info.Srtt == 0 {
		return st
	}
	return kernelState{SRTT: time.Duration(info.Srtt) * time.Millisecond, Queued: int64(info.Snd_sbbytes), OK: true}
}
