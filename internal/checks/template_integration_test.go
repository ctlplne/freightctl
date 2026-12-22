//go:build integration

package checks

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Every test has a database of its own. Making one from nothing replays all
// migrations, which takes longer than most tests do. So the first test makes
// an empty one, and all of them start from a copy of it. Each copy still goes
// through Migrate's checksums and Open's role and row-security checks.
var checksTemplate struct {
	once     sync.Once
	name     string
	adminRef string
	err      error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if err := dropChecksTemplate(); err != nil {
		fmt.Fprintln(os.Stderr, "the template database of the check tests was not removed")
		code = 1
	}
	os.Exit(code)
}

func checksTemplateName(t *testing.T, adminRef string) string {
	t.Helper()
	checksTemplate.once.Do(func() {
		// The first test must not pay for this out of its own minute.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		name := "freightctl_checks_template_" + strings.ReplaceAll(secure.NewID(), "-", "")
		if checksTemplate.err = onDatabase(ctx, adminRef, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()+" TEMPLATE template0"); checksTemplate.err != nil {
			return
		}
		checksTemplate.name, checksTemplate.adminRef = name, adminRef
		ref := filepath.Join(t.TempDir(), "template.dsn")
		if checksTemplate.err = databaseReference(adminRef, name, ref); checksTemplate.err != nil {
			return
		}
		checksTemplate.err = store.Migrate(ctx, ref, filepath.Join(filepath.Dir(adminRef), "pg-runtime-password"))
	})
	if checksTemplate.err != nil {
		t.Fatal("prepare the template database", checksTemplate.err)
	}
	return checksTemplate.name
}

func dropChecksTemplate() error {
	if checksTemplate.name == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return onDatabase(ctx, checksTemplate.adminRef, "DROP DATABASE "+pgx.Identifier{checksTemplate.name}.Sanitize()+" WITH (FORCE)")
}

func onDatabase(ctx context.Context, ref, sql string) error {
	secret, err := secure.ReadSecret(ref, 4096)
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, string(secret.Bytes))
	secret.Close()
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	_, err = conn.Exec(ctx, sql)
	return err
}

// databaseReference writes ref again for another database of the same server.
func databaseReference(ref, name, path string) error {
	secret, err := secure.ReadSecret(ref, 4096)
	if err != nil {
		return err
	}
	defer secret.Close()
	u, err := url.Parse(string(secret.Bytes))
	if err != nil {
		return err
	}
	u.Path = "/" + name
	return os.WriteFile(path, []byte(u.String()), 0600)
}
