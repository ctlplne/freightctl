//go:build !linux && !darwin

package accel

import "net"

const rttSource = "unavailable"

// Without a kernel RTT the controller cannot tell loss from congestion, so
// it keeps one ordinary connection: resumable, but not accelerated.
func tcpState(*net.TCPConn) kernelState { return kernelState{} }
