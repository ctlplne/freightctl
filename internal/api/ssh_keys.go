package api

import (
	"errors"
	"net/http"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// SSH keys: the public keys with which an account signs in over SFTP. People look
// after their own, and managers of accounts after those of others (docs/ssh-keys.md).
var sshKeyRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/ssh-keys",
	"POST /v1/tenants/{tenant}/partners/{partner}/ssh-keys",
	"POST /v1/tenants/{tenant}/partners/{partner}/ssh-keys/{key}/remove",
}

type sshKeyRequest struct {
	// AccountID is whose key it is; without it, the caller's.
	AccountID string `json:"account_id,omitempty"`
	Label     string `json:"label"`
	// PublicKey is the line in the file that ends in .pub.
	PublicKey string `json:"public_key"`
}

func (s *Server) sshKeys(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	requestKey := r.Header.Get("Idempotency-Key")
	if r.Method == http.MethodPost && (len(r.Header.Values("Idempotency-Key")) != 1 || !store.ValidBrowserOperationKey(requestKey)) {
		fail(w, 400, "invalid_idempotency_key")
		return
	}
	db, status := s.Service.DB, http.StatusOK
	var out any
	switch r.Pattern {
	case sshKeyRoutes[0]:
		out, err = db.SSHKeys(r.Context(), scope, r.URL.Query().Get("account_id"))
	case sshKeyRoutes[1]:
		var in sshKeyRequest
		if boundedControlInput(w, r, 32<<10, &in) != nil {
			fail(w, 400, "invalid_ssh_key")
			return
		}
		// Somebody took the wrong of the two files. It is neither read nor kept, and
		// they have to know that it is no longer a secret between them and this server.
		if strings.Contains(in.PublicKey, "PRIVATE KEY") || strings.Contains(in.PublicKey, "PuTTY-User-Key-File") {
			fail(w, 400, "ssh_private_key")
			return
		}
		public, parsed := secure.ParseSSHAuthorizedKey([]byte(in.PublicKey))
		if parsed != nil {
			code := "invalid_ssh_key"
			if errors.Is(parsed, secure.ErrSSHKeyKind) {
				code = "unsupported_ssh_key"
			}
			fail(w, 400, code)
			return
		}
		var added *store.SSHKeyResult
		if added, err = db.AddSSHKey(r.Context(), scope, requestKey, store.SSHKeyCommand{Account: in.AccountID, Label: in.Label, Public: public}); err == nil && !added.Replayed {
			status = http.StatusCreated
		}
		out = added
	default:
		if !noBrowserBody(w, r) {
			fail(w, 400, "invalid_ssh_key")
			return
		}
		out, err = db.RemoveSSHKey(r.Context(), scope, requestKey, r.PathValue("key"))
	}
	switch {
	case errors.Is(err, store.ErrSSHKeyInput):
		fail(w, 400, "invalid_ssh_key_label")
	case errors.Is(err, store.ErrSSHKeyTaken):
		fail(w, 409, "ssh_key_taken")
	case errors.Is(err, store.ErrSSHKeyLimit):
		fail(w, 409, "ssh_key_limit")
	case err != nil:
		failure(w, err)
	default:
		respond(w, status, out)
	}
}
