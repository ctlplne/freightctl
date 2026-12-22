package sftpd

import (
	"errors"
	"net"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// A quarter of the server for one address or account, half for one tenant,
// and what leaves makes room again.
func TestSharesOfConnectionsSessionsAndUploads(t *testing.T) {
	s, err := New(&custody.Service{}, Limits{Connections: 32, Writers: 32})
	if err != nil {
		t.Fatal(err)
	}
	from := func(address string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(address), Port: 4711} }
	var leave []func()
	for range 8 {
		out, ok := s.Admit(from("192.0.2.1"))
		if !ok {
			t.Fatal("an address was refused its share")
		}
		leave = append(leave, out)
	}
	if _, ok := s.Admit(from("192.0.2.1")); ok {
		t.Fatal("one address holds more than a quarter of the connections")
	}
	out, ok := s.Admit(from("192.0.2.2"))
	if !ok {
		t.Fatal("another address was refused")
	}
	out()
	leave[0]()
	if out, ok = s.Admit(from("192.0.2.1")); !ok {
		t.Fatal("the place that was left is not free")
	}
	out()

	for name, enter := range map[string]func(tenant, actor string) (func(), error){
		"sessions": func(tenant, actor string) (func(), error) {
			return s.signIn(secure.SSHPrincipal{Tenant: tenant, Actor: actor})
		},
		"uploads": func(tenant, actor string) (func(), error) {
			return s.openUpload(store.Scope{Tenant: tenant, Actor: actor})
		},
	} {
		take := func(n int, tenant, actor string) {
			t.Helper()
			for range n {
				if _, err := enter(tenant, actor); err != nil {
					t.Fatalf("%s: %s of %s was refused its share: %v", name, actor, tenant, err)
				}
			}
		}
		refused := func(tenant, actor string) error {
			t.Helper()
			_, err := enter(tenant, actor)
			if err == nil {
				t.Fatalf("%s: %s of %s got more than its share", name, actor, tenant)
			}
			return err
		}
		take(8, "one", "a")
		if err := refused("one", "a"); !errors.Is(err, errUploadShare) && !errors.Is(err, errSessionShare) {
			t.Fatal(name, err)
		}
		take(8, "one", "b")
		refused("one", "c") // the tenant holds half
		take(8, "two", "a") // the same name in another tenant is somebody else
		take(8, "two", "b")
		if err := refused("three", "a"); !errors.Is(err, errUploadsFull) && !errors.Is(err, errServerFull) {
			t.Fatal(name, err)
		}
	}
	for _, limits := range []Limits{{0, 1}, {1, 0}, {1025, 1}, {1, 1025}} {
		if _, err := New(&custody.Service{}, limits); err == nil {
			t.Error("accepted", limits)
		}
	}
}
