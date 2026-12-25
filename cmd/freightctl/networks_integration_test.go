//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/store"
)

// The operator's command shows the rules, replaces them only with the
// revision in hand, and says for one tenant where an address leads without
// contacting it. A server's own login may look and try, and change nothing.
func TestTheOperatorSetsAndTriesTheNetworkRulesByCommand(t *testing.T) {
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	dir := privateCLIDirectory(t)
	in := cleanExitInstallation(t, t.Context(), adminRef, runtimeRef, dir, "networks")
	run := func(ref string, args ...string) (string, error) {
		var out bytes.Buffer
		err := runNetworks(t.Context(), append([]string{"--admin-dsn-file", ref}, args...), &out, io.Discard)
		return out.String(), err
	}
	rules := func(ref string, args ...string) store.NetworkRules {
		t.Helper()
		out, err := run(ref, args...)
		var r store.NetworkRules
		if err != nil || json.Unmarshal([]byte(out), &r) != nil {
			t.Fatal(args, err, out)
		}
		return r
	}
	file := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	try := func(ref, address, tenant string) networkCheck {
		t.Helper()
		out, err := run(ref, "--check", address, "--tenant", tenant)
		var c networkCheck
		if err != nil || json.Unmarshal([]byte(out), &c) != nil {
			t.Fatal(address, err, out)
		}
		return c
	}

	for _, ref := range []string{in.adminDSN, in.runtimeDSN} {
		if r := rules(ref); r.Revision != 0 || !r.Standard || len(r.Allow) != 2 || r.Allow[0].Network != "public" || r.Allow[1].Network != "loopback" {
			t.Fatalf("a new installation has %+v", r)
		}
	}
	mine, other := in.scope.Tenant, secure.NewID()
	if c := try(in.runtimeDSN, "10.20.1.1:22", mine); c.Allowed || c.Error != "" || len(c.LeadsTo) != 1 || c.LeadsTo[0].Class != "a private network" {
		t.Fatalf("a private address by the standard rules: %+v", c)
	}
	if c := try(in.runtimeDSN, "nobody.invalid:22", mine); c.Allowed || c.Error == "" || len(c.LeadsTo) != 0 {
		t.Fatalf("a name without an address: %+v", c)
	}

	partner := file("partner.json", `{"schema":"freightctl-networks/v1","allow":[{"network":"public"},{"network":"10.20.0.0/16","ports":["22"],"tenants":["`+mine+`"]}]}`)
	refuse := func(why string, want error, ref string, args ...string) {
		t.Helper()
		before := rules(in.adminDSN)
		out, err := run(ref, args...)
		if err == nil || out != "" || want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %v %s", why, err, out)
		}
		if after := rules(in.adminDSN); after.Revision != before.Revision {
			t.Errorf("%s changed the rules", why)
		}
	}
	refuse("a revision that is not the present one", store.ErrRevision, in.adminDSN, "--set", partner, "--expected-revision", "3")
	refuse("no revision", errNetworksInput, in.adminDSN, "--set", partner)
	refuse("a server's own login", nil, in.runtimeDSN, "--set", partner, "--expected-revision", "0")
	if r := rules(in.adminDSN, "--set", partner, "--expected-revision", "0"); r.Revision != 1 || r.Standard || len(r.Allow) != 2 || r.SetBy == "" || r.SetAt == nil {
		t.Fatalf("the rules just set: %+v", r)
	}
	for _, c := range []struct {
		address, tenant string
		allowed         bool
	}{
		{"10.20.1.1:22", mine, true}, {"10.20.1.1:22", other, false}, {"10.20.1.1:990", mine, false}, {"10.21.1.1:22", mine, false},
		{"127.0.0.1:22", mine, false}, {"192.0.2.10:22", mine, false}, {"1.1.1.1:443", other, true}, {"169.254.169.254:80", mine, false},
	} {
		if got := try(in.runtimeDSN, c.address, c.tenant); got.Allowed != c.allowed || got.Revision != 1 || got.Tenant != c.tenant {
			t.Errorf("%s for %s: %+v, want %v", c.address, c.tenant, got, c.allowed)
		}
	}

	refuse("a tenant nobody could be", errNetworksInput, in.adminDSN, "--check", "10.20.1.1:22", "--tenant", "everybody")
	refuse("a check without a tenant", errNetworksInput, in.adminDSN, "--check", "10.20.1.1:22")
	refuse("a check and a change together", errNetworksInput, in.adminDSN, "--check", "10.20.1.1:22", "--tenant", mine, "--standard", "--expected-revision", "1")
	refuse("a file and the standard together", errNetworksInput, in.adminDSN, "--set", partner, "--standard", "--expected-revision", "1")
	refuse("a word too many", errNetworksInput, in.adminDSN, "show")
	refuse("an address that is none", nil, in.adminDSN, "--check", "localhost:22", "--tenant", mine)
	for why, content := range map[string]string{
		"a misspelled field":          `{"schema":"freightctl-networks/v1","allow":[{"network":"public","port":["22"]}]}`,
		"no list":                     `{"schema":"freightctl-networks/v1"}`,
		"another schema":              `{"schema":"freightctl-networks/v2","allow":[]}`,
		"the cloud's metadata server": `{"schema":"freightctl-networks/v1","allow":[{"network":"169.254.169.254"}]}`,
		"bits behind the prefix":      `{"schema":"freightctl-networks/v1","allow":[{"network":"10.20.1.1/16"}]}`,
		"no JSON":                     `10.20.0.0/16`,
	} {
		refuse(why, egress.ErrRules, in.adminDSN, "--set", file("wrong.json", content), "--expected-revision", "1")
	}
	refuse("a missing file", nil, in.adminDSN, "--set", filepath.Join(dir, "missing.json"), "--expected-revision", "1")

	// Nothing at all is a list too, and the way back is one word.
	if r := rules(in.adminDSN, "--set", file("nothing.json", `{"schema":"freightctl-networks/v1","allow":[]}`), "--expected-revision", "1"); r.Revision != 2 || r.Standard || len(r.Allow) != 0 {
		t.Fatalf("an empty list: %+v", r)
	}
	if c := try(in.runtimeDSN, "1.1.1.1:443", mine); c.Allowed {
		t.Fatal("an empty list allows the Internet")
	}
	if r := rules(in.adminDSN, "--standard", "--expected-revision", "2"); r.Revision != 3 || !r.Standard {
		t.Fatalf("back to the standard: %+v", r)
	}
	if out, err := run(in.adminDSN); err != nil || strings.Contains(out, "postgres://") {
		t.Fatal("what the command prints", err)
	}
}
