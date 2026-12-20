package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// runEmergencyAccess opens a time-limited way back into a partner whose
// administrators are all locked out (docs/emergency-access.md). It needs the
// database administrator reference. The new credential goes only to a new
// owner-only token file; the account it opens is labeled with the reason,
// expires by itself and is recorded in the audit history, so every account
// manager sees it. A refused request leaves no token file behind.
func runEmergencyAccess(ctx context.Context, admin, tenant, partner, tokenPath, reason string, permissions []string, lifetime time.Duration, stdout, stderr io.Writer) error {
	if len(permissions) == 0 {
		permissions = store.DefaultEmergencyPermissions
	}
	if tokenPath == "" || !store.ValidEmergencyAccess(reason, permissions, lifetime) {
		return store.ErrEmergencyAccessInput
	}
	if err := secure.WriteToken(tokenPath); err != nil {
		return err
	}
	grant, err := store.GrantEmergencyAccess(ctx, admin, tenant, partner, tokenPath, reason, permissions, lifetime)
	if err != nil {
		if removeErr := os.Remove(tokenPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return errors.Join(err, removeErr)
		}
		return err
	}
	fmt.Fprintf(stderr, "freightctl: emergency access is open until %s; every account manager sees %q under Attention. Revoke it as soon as ordinary access works again.\n",
		grant.ExpiresAt.Format(time.RFC3339), grant.Label)
	return json.NewEncoder(stdout).Encode(grant)
}
