//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestReferencesOfAWindowsServerAreStored: PostgreSQL takes the absolute
// path of a mail password or a scanner socket as Unix and as Windows write
// it, and still refuses a path that depends on where a program was started.
func TestReferencesOfAWindowsServerAreStored(t *testing.T) {
	f := newBrowserFixture(t)
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	paths := map[string]bool{
		`/etc/freightctl/relay.password`: true, `C:\ProgramData\freightctl\relay.password`: true,
		`d:\relay.password`: true, `\\files\secrets\relay.password`: true,
		`relay.password`: false, `..\relay.password`: false, `C:relay.password`: false,
		`\relay.password`: false, `C:/relay.password`: false, `\\`: false, ``: false,
		"relay\n/etc/relay.password": false,
	}

	// The runtime account stores the first one through the service.
	sub, err := f.db.CreateNotificationSubscription(f.ctx, f.scope, NotificationSubscription{ID: secure.NewID(), Folder: "/", FilenameRegex: `\.csv$`, Mail: &NotificationMail{
		Address: "127.0.0.1:2525", ServerName: "relay.freightctl.test", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("a", 64),
		User: "svc-files", PasswordReference: "/etc/freightctl/relay.password", PasswordSHA256: strings.Repeat("b", 64),
		From: "freightctl@corp.example", To: "ops@partner.example"}})
	if err != nil {
		t.Fatal(err)
	}
	// The service here is no Windows program, so the others are put straight
	// into the row. Replica mode skips triggers, never a CHECK.
	for path, good := range paths {
		err := pgx.BeginFunc(f.ctx, admin, func(tx pgx.Tx) error {
			if _, err := tx.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
				return err
			}
			tag, err := tx.Exec(f.ctx, `UPDATE notification_subscriptions SET endpoint=jsonb_set(endpoint,'{password_reference}',to_jsonb($2::text)) WHERE subscription_id=$1`, sub.ID, path)
			if err == nil && tag.RowsAffected() != 1 {
				return errors.New("no such subscription")
			}
			return err
		})
		var refused *pgconn.PgError
		if good && err != nil || !good && (!errors.As(err, &refused) || refused.ConstraintName != "notification_subscriptions_endpoint_check") {
			t.Errorf("mail password at %q: %v", path, err)
		}
		var shape bool
		if err = admin.QueryRow(f.ctx, `SELECT freightctl_scanner_definition_shape(jsonb_build_object('kind','clamd-instream-v1','socket_reference',$1::text))`, path).Scan(&shape); err != nil || shape != good {
			t.Errorf("scanner socket at %q: %v %v", path, shape, err)
		}
	}
	var shape bool
	if err = admin.QueryRow(f.ctx, `SELECT freightctl_scanner_definition_shape('{"kind":"clamd-instream-v1"}')`).Scan(&shape); err != nil || shape {
		t.Error("a scanner without a socket", shape, err)
	}
}
