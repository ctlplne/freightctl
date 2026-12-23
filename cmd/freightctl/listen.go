package main

import (
	"errors"
	"flag"
	"net"

	"github.com/ctlplne/freightctl/internal/proxyhdr"
)

// forwarders are the networks of --proxy-from.
type forwarders []*net.IPNet

func (l *forwarders) String() string { return "" }

func (l *forwarders) Set(raw string) error {
	networks, err := cidrList(raw)
	if err != nil || !proxyhdr.ValidTrust(networks) {
		return errors.New("must be up to 16 comma-separated networks such as 10.0.0.5/32, and not every address")
	}
	*l = networks
	return nil
}

func proxyFrom(f *flag.FlagSet) *forwarders {
	l := new(forwarders)
	f.Var(l, "proxy-from", "every server: comma-separated networks of forwarders, such as the gateway link, whose connections begin with a PROXY protocol v2 header naming the real client; required from them, never read from anyone else")
	return l
}

// listenTCP opens a server's listener. Connections from a forwarder are
// known by the address of the client it names.
func listenTCP(address string, from forwarders) (net.Listener, error) {
	l, err := net.Listen("tcp", address)
	if err != nil || len(from) == 0 {
		return l, err
	}
	return &proxyhdr.Listener{Listener: l, Trusted: from, Timeout: proxyhdr.HeaderTimeout}, nil
}
