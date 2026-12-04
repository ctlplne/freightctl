//go:build linux

package accel

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

const rttSource = "linux_tcp_info"

// tcpState reads the kernel's smoothed and minimum RTT for one connection,
// and how many written bytes the kernel still holds (unsent or unacked).
func tcpState(c *net.TCPConn) (st kernelState) {
	raw, err := c.SyscallConn()
	if err != nil {
		return st
	}
	var info *unix.TCPInfo
	var outq int
	if raw.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil {
			outq, err = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ)
		}
	}) != nil || err != nil || info == nil || info.Rtt == 0 {
		return st
	}
	return kernelState{SRTT: time.Duration(info.Rtt) * time.Microsecond, MinRTT: time.Duration(info.Min_rtt) * time.Microsecond, Queued: int64(max(outq, 0)), OK: true}
}
