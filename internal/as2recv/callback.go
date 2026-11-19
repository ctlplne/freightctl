package as2recv

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

type CallbackHandler struct {
	delivery *delivery.Service
	scope    store.Scope
	target   delivery.AS2CallbackTarget
	slots    chan struct{}
}

func NewCallback(ctx context.Context, service *delivery.Service, scope store.Scope, target delivery.AS2CallbackTarget) (*CallbackHandler, error) {
	if err := service.CheckAS2CallbackTarget(ctx, scope, target); err != nil {
		return nil, err
	}
	return &CallbackHandler{delivery: service, scope: scope, target: target, slots: make(chan struct{}, 2)}, nil
}

func (h *CallbackHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != as2.CallbackPath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.TLS == nil || r.TLS.Version < secure.TLSConfig().MinVersion {
		http.Error(w, "AS2 receipt endpoint unavailable", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "AS2 receipts require POST", http.StatusMethodNotAllowed)
		return
	}
	headers, err := as2.ReadCallbackHeaders(r.Header)
	if err != nil {
		http.Error(w, "invalid AS2 receipt headers", http.StatusBadRequest)
		return
	}
	if r.ContentLength > as2.MaxSignedMDN {
		http.Error(w, "AS2 receipt exceeds its limit", http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "AS2 receipt endpoint busy", http.StatusServiceUnavailable)
		return
	}
	body := http.MaxBytesReader(w, r.Body, as2.MaxSignedMDN)
	defer body.Close()
	wire, err := io.ReadAll(body)
	defer secure.Clear(wire)
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			http.Error(w, "AS2 receipt exceeds its limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "incomplete AS2 receipt", http.StatusBadRequest)
		}
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	err = h.delivery.AcceptAS2Callback(ctx, h.scope, h.target, headers, wire)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, delivery.ErrAS2CallbackReceipt):
		http.Error(w, "AS2 receipt failed verification", http.StatusUnprocessableEntity)
	case errors.Is(err, store.ErrUnauthorized), errors.Is(err, store.ErrForbidden),
		errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrDispatchApproval):
		http.Error(w, "AS2 receipt refused", http.StatusForbidden)
	case errors.Is(err, store.ErrState), errors.Is(err, store.ErrRevision), errors.Is(err, store.ErrConflict):
		http.Error(w, "AS2 receipt conflicts with the selected delivery", http.StatusConflict)
	case errors.Is(err, delivery.ErrAS2CallbackPending):
		w.Header().Set("Retry-After", "5")
		http.Error(w, "AS2 delivery is still publishing", http.StatusServiceUnavailable)
	default:
		http.Error(w, "AS2 receipt acceptance unavailable", http.StatusServiceUnavailable)
	}
}
