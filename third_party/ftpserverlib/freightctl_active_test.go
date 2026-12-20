package ftpserver

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestFreightctlActiveParserAcceptsRFC2428Delimiter(t *testing.T) {
	for _, parameter := range []string{"|1|127.0.0.1|2048|", "#1#127.0.0.1#2048#"} {
		addr, err := parseEPRTAddr(parameter)
		if err != nil || addr == nil || !addr.IP.Equal(net.ParseIP("127.0.0.1")) || addr.Port != 2048 {
			t.Fatalf("valid EPRT endpoint %q differs: %v", parameter, err)
		}
	}
}

func TestFreightctlActiveParserRejectsDNSOverflowAndFamilyMismatch(t *testing.T) {
	for _, parameter := range []string{"|1|localhost|2048|", "|2|127.0.0.1|2048|", "|1|::1|2048|", "|1|127.0.0.1|65536|", "|1|127.0.0.1|+2048|", "|1|127.0.0.1|2048|extra"} {
		if _, err := parseEPRTAddr(parameter); err == nil {
			t.Fatalf("invalid EPRT endpoint accepted: %q", parameter)
		}
	}
	for _, parameter := range []string{"127,0,0,1,256,0", "999,0,0,1,8,0", "127,0,0,1,0,0", "localhost,0,0,1,8,0"} {
		if _, err := parsePORTAddr(parameter); err == nil {
			t.Fatalf("invalid PORT endpoint accepted: %q", parameter)
		}
	}
}

// activeDialerDriver dials through its own path and records the destination.
type activeDialerDriver struct {
	TestServerDriver
	asked *net.TCPAddr
	conn  net.Conn
	err   error
}

func (d *activeDialerDriver) DialActive(raddr *net.TCPAddr, _ time.Duration) (net.Conn, error) {
	d.asked = raddr
	return d.conn, d.err
}

func TestFreightctlActiveDialerReplacesTheDirectDial(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	raddr := &net.TCPAddr{IP: net.ParseIP("192.0.2.7"), Port: 40000}
	driver := &activeDialerDriver{conn: near}
	handler := &activeTransferHandler{raddr: raddr, settings: &Settings{ConnectionTimeout: 1, ActiveTransferPortNon20: true}, driver: driver}
	conn, err := handler.Open()
	if err != nil || driver.asked != raddr {
		t.Fatalf("the driver's dialer was not used: %v %v", driver.asked, err)
	}
	go conn.Write([]byte("x"))
	got := make([]byte, 1)
	if _, err = io.ReadFull(far, got); err != nil || got[0] != 'x' {
		t.Fatal("the dialed connection is not the one returned", err)
	}
	conn.Close()

	// A refusal fails the transfer; nothing is dialed directly instead.
	refused := &activeDialerDriver{err: errors.New("the gateway refused")}
	handler = &activeTransferHandler{raddr: raddr, settings: &Settings{ConnectionTimeout: 1, ActiveTransferPortNon20: true}, driver: refused}
	if c, err := handler.Open(); err == nil || c != nil {
		t.Fatal("a refused gateway dial still produced a connection")
	}
}
