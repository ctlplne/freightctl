//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestLinkGraceCLISetsAndReads runs link-grace and link-grace-set through the
// real command entry point on PostgreSQL.
func TestLinkGraceCLISetsAndReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	tenant, partner, token := secure.NewID(), secure.NewID(), filepath.Join(t.TempDir(), "admin")
	if err := secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, tenant, partner, token); err != nil {
		t.Fatal(err)
	}
	command := func(name string, extra ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		previous := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		done := make(chan struct{})
		go func() { out.ReadFrom(r); close(done) }()
		err = run(append([]string{name, "-dsn-file", runtimeRef, "-token-file", token, "-tenant", tenant, "-partner", partner}, extra...))
		w.Close()
		os.Stdout = previous
		<-done
		return out.String(), err
	}
	if out, err := command("link-grace"); err != nil || !strings.Contains(out, `"grace_days":null,"revision":0`) {
		t.Fatal("before any rule", out, err)
	}
	if _, err := command("link-grace-set", "-grace-days", "91"); !errors.Is(err, store.ErrLinkGraceInput) {
		t.Fatal("91 days accepted", err)
	}
	if out, err := command("link-grace-set", "-grace-days", "14", "-expected-revision", "0"); err != nil || !strings.Contains(out, `"grace_days":14,"revision":1`) {
		t.Fatal("set", out, err)
	}
	if out, err := command("link-grace"); err != nil || !strings.Contains(out, `"grace_days":14,"revision":1`) {
		t.Fatal("read", out, err)
	}
	if out, err := command("link-grace-set", "-grace-days", "0", "-expected-revision", "1"); err != nil || !strings.Contains(out, `"grace_days":null,"revision":2`) {
		t.Fatal("turn off", out, err)
	}
}
