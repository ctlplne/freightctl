package api

import (
	"errors"
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
)

// Attention digests (store/attention_digests.go): an account sees its own
// digests and may stop one. Making a digest configures the operator's mail
// relay by file reference, so it stays a CLI action
// (attention-digest-create), as adding a notification destination does.
var attentionDigestRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/attention-digests",
	"POST /v1/tenants/{tenant}/partners/{partner}/attention-digests/{digest}/revoke",
}

type attentionDigestList struct {
	Digests []store.AttentionDigest `json:"digests"`
}

// attentionDigestRevokeRequest is empty: the path names the digest.
type attentionDigestRevokeRequest struct{}

type attentionDigestRevoked struct {
	DigestID string `json:"digest_id"`
	State    string `json:"state"`
}

func (s *Server) attentionDigests(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	if r.Pattern == attentionDigestRoutes[0] {
		var list []store.AttentionDigest
		if list, err = s.Service.DB.AttentionDigests(r.Context(), scope); err == nil {
			result = attentionDigestList{Digests: list}
		}
	} else {
		var in attentionDigestRevokeRequest
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrDigestInput
		} else if err = s.Service.DB.RevokeAttentionDigest(r.Context(), scope, r.PathValue("digest")); err == nil {
			result = attentionDigestRevoked{DigestID: r.PathValue("digest"), State: "revoked"}
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// digestStatus names the digest's own refusal.
func digestStatus(err error) (int, string, bool) {
	if errors.Is(err, store.ErrDigestInput) {
		return 400, "invalid_attention_digest", true
	}
	return 0, "", false
}
