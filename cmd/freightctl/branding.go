package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/ctlplne/freightctl/internal/branding"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// runBranding is the CLI face of partner branding: the same store calls and
// the same logo tracing as the API, so PostgreSQL re-checks every change.
// branding-set reads {"expected_revision","display_name","accent","message",
// "keep_logo"} from -request-file and an optional PNG from -logo-file.
func runBranding(ctx context.Context, command string, o shareCLI, logoFile string, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return store.ErrBrandingInput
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
	var in store.BrandingInput
	if command == "branding-set" {
		if err = readRegistrationRequest(o.Input, 2<<10, &in); err != nil {
			return store.ErrBrandingInput
		}
		if logoFile != "" {
			if in.KeepLogo {
				return store.ErrBrandingInput
			}
			f, err := os.Open(logoFile)
			if err != nil {
				return errors.New("cannot open the logo file")
			}
			raw, err := io.ReadAll(io.LimitReader(f, branding.LogoMaxInput+1))
			f.Close()
			if err != nil {
				return err
			}
			if in.Logo, err = branding.NormalizeLogo(raw); err != nil {
				return err
			}
		}
	}
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	switch command {
	case "branding-status":
		result, err = db.Branding(ctx, scope)
	case "branding-set":
		result, err = db.SetBranding(ctx, scope, in)
	default:
		err = store.ErrBrandingInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}
