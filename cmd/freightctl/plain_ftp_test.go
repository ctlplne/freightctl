package main

import "testing"

func TestPlainFTPPolicyNeedsExplicitCanonicalNetworks(t *testing.T) {
	if p, err := plainFTPPolicy(false, "", false); p != nil || err != nil {
		t.Fatal("default must stay encrypted-only", p, err)
	}
	for _, bad := range []struct {
		enabled  bool
		networks string
		implicit bool
	}{
		{false, "127.0.0.1/32", false}, // networks without the opt-in
		{true, "", false},              // opt-in without networks
		{true, "127.0.0.1/32", true},   // implicit FTPS has no plain phase
		{true, "0.0.0.0/0", false},     // every IPv4 address
		{true, "::/0", false},          // every IPv6 address
		{true, "127.0.0.1/8", false},   // not canonical: host bits set
		{true, "127.0.0.1", false},     // not a CIDR
		{true, "127.0.0.1/32,", false}, // empty member
		{true, "10.0.0.0/8,10.0.0.1/32,10.0.0.2/32,10.0.0.3/32,10.0.0.4/32,10.0.0.5/32,10.0.0.6/32,10.0.0.7/32,10.0.0.8/32,10.0.0.9/32,10.0.0.10/32,10.0.0.11/32,10.0.0.12/32,10.0.0.13/32,10.0.0.14/32,10.0.0.15/32,10.0.0.16/32", false},
	} {
		if p, err := plainFTPPolicy(bad.enabled, bad.networks, bad.implicit); p != nil || err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
	p, err := plainFTPPolicy(true, "127.0.0.1/32,::1/128", false)
	if err != nil || len(p.Networks) != 2 || p.Networks[1].String() != "::1/128" {
		t.Fatal(p, err)
	}
}
