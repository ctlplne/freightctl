package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

type mfaCLI struct {
	DSN, Token, Tenant, Partner, Key, Account string
	MFAKey, PreviousMFAKey, CodeFile, Output  string
}

// runMFA is the CLI face of the MFA routes: the same store calls, so
// PostgreSQL re-checks every transition. Secrets never go to stdout: the
// enrollment secret and recovery codes are written to a new protected file,
// and a code is read from a protected file or standard input ("-"), never
// from the command line where other users could see it.
func runMFA(ctx context.Context, command string, o mfaCLI, stdin io.Reader, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrMFAInput
	}
	token, err := secure.ReadSecret(o.Token, 64)
	if err != nil {
		return err
	}
	if len(token.Bytes) != 64 {
		token.Close()
		return store.ErrUnauthorized
	}
	scope := store.Scope{Tenant: o.Tenant, Partner: o.Partner, TokenHash: secure.Digest(token.Bytes)}
	token.Close()
	var key *secure.MFAKey
	if command == "mfa-rekey" && o.PreviousMFAKey == "" {
		return errors.New("mfa-rekey needs -mfa-previous-key-file (the old key) and -mfa-key-file (the new key)")
	}
	if command == "mfa-enroll" || command == "mfa-confirm" || command == "mfa-disable" || command == "mfa-rekey" {
		if key, err = secure.LoadMFAKeys(o.MFAKey, o.PreviousMFAKey); err != nil {
			return err
		}
		defer key.Close()
	}
	code := ""
	if command == "mfa-confirm" || command == "mfa-disable" {
		if code, err = readMFACode(o.CodeFile, stdin); err != nil {
			return err
		}
	}
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	switch command {
	case "mfa-status":
		result, err = db.MFAStatusOf(ctx, scope, o.Account)
	case "mfa-enroll":
		if _, statErr := os.Lstat(o.Output); !os.IsNotExist(statErr) {
			return errors.New("enrollment output must be a new file")
		}
		var e *store.MFAEnrollment
		if e, err = db.BeginMFAEnrollment(ctx, scope, o.Key, key, "freightctl"); err == nil {
			if err = writeArtifact(o.Output, e); err == nil {
				result = map[string]any{"status": e.Status, "replayed": e.Replayed, "output": o.Output}
			}
		}
	case "mfa-confirm":
		result, err = db.ConfirmMFAEnrollment(ctx, scope, o.Key, code, key)
	case "mfa-disable":
		result, err = db.DisableMFA(ctx, scope, o.Key, code, key)
	case "mfa-reset":
		result, err = db.ResetMFA(ctx, scope, o.Key, o.Account)
	case "mfa-rekey":
		result, err = rekeyMFA(ctx, db, scope, o.Key, key)
	default:
		err = store.ErrMFAInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

func readMFACode(path string, stdin io.Reader) (string, error) {
	var raw []byte
	if path == "-" {
		b, err := io.ReadAll(io.LimitReader(stdin, 65))
		if err != nil || len(b) > 64 {
			return "", store.ErrMFAInput
		}
		raw = b
	} else {
		s, err := secure.ReadSecret(path, 64)
		if err != nil {
			return "", err
		}
		defer s.Close()
		raw = append([]byte(nil), s.Bytes...)
	}
	defer secure.Clear(raw)
	code := strings.TrimRight(string(raw), "\r\n")
	if code == "" || len(code) > 32 {
		return "", store.ErrMFAInput
	}
	return code, nil
}

// rekeyMFA runs rekey passes until no enrollment of this partner is left
// under the previous key, or a pass moves nothing (an enrollment that a
// sign-in holds right now, or one that does not open). Pass n uses the
// idempotency key KEY.n, so running the same command again replays the
// passes already done and continues from there.
func rekeyMFA(ctx context.Context, db *store.Store, scope store.Scope, key string, keys *secure.MFAKey) (any, error) {
	if len(key) > 120 {
		return nil, store.ErrMFAInput
	}
	total := map[string]any{"passes": 0, "rekeyed": 0, "replayed_passes": 0}
	for pass := 1; pass <= 1000; pass++ {
		r, err := db.RekeyMFA(ctx, scope, key+"."+strconv.Itoa(pass), keys)
		if err != nil {
			return nil, err
		}
		if r.Replayed {
			total["replayed_passes"] = total["replayed_passes"].(int) + 1
		}
		total["passes"], total["rekeyed"] = pass, total["rekeyed"].(int)+r.Rekeyed
		total["from_key_id"], total["to_key_id"], total["remaining"], total["other_keys"], total["unopened"] = r.FromKeyID, r.ToKeyID, r.Remaining, r.OtherKeys, r.Unopened
		if r.Remaining == 0 || r.Rekeyed == 0 && !r.Replayed {
			break
		}
	}
	return total, nil
}
