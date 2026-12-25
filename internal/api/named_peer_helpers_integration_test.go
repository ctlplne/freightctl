//go:build integration && (s3peer || azurepeer || gcspeer) && (linux || darwin)

package api

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// The servers of these journeys run on this machine and have DNS names, as they
// have elsewhere. A small DNS server of the tests knows every name that ends in
// partner.example, and no other.
func init() {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go answerNames(l)
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", l.LocalAddr().String())
	}}
}

func answerNames(l net.PacketConn) {
	for question := make([]byte, 1500); ; {
		n, from, err := l.ReadFrom(question)
		if err != nil {
			return
		}
		q, end, labels := question[:n], 12, []string{}
		for end < n && q[end] != 0 && end+1+int(q[end]) < n {
			labels = append(labels, string(q[end+1:end+1+int(q[end])]))
			end += 1 + int(q[end])
		}
		if end += 5; end > n { // the last label is empty; type and class follow
			continue
		}
		answer := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end]...)
		if !strings.HasSuffix(strings.Join(labels, "."), ".partner.example") {
			answer[3] = 0x83 // there is no such name
		} else if binary.BigEndian.Uint16(q[end-4:]) == 1 {
			answer[7] = 1
			answer = append(answer, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
		}
		_, _ = l.WriteTo(answer, from)
	}
}

// named is the address of a server on this machine with a name instead of its
// number.
func named(t *testing.T, name, address string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	return net.JoinHostPort(name+".partner.example", port)
}
