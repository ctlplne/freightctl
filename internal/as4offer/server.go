// Package as4offer answers a partner's AS4 PullRequests (P-AS4-SEND pull
// response). It is our own counter where one named courier collects
// parcels: the courier proves who it is with a signature from the pinned
// certificate, gets the oldest parcel left for it on its channel (the
// identical signed message a push would send), and hands back a signed
// slip (the receipt) that completes the delivery.
package as4offer

import (
	"context"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// Path is where partners pull and post receipts.
const Path = "/as4"

// HoldOffer is how long an offered message is held back after it was
// handed to the puller, so a slow receipt does not make every next pull
// return the same message.
const HoldOffer = 30 * time.Second

var ErrConfiguration = errors.New("invalid protected AS4 pull responder configuration")

// Config names one channel and the one certificate allowed to pull it.
// With CallbackReceipts the counter also takes the signed receipts that
// partners post back for pushed deliveries under a callback agreement
// (each checked against that delivery's pinned receiver certificate); the
// channel fields may then be empty, for a counter that takes receipts
// only.
type Config struct {
	Schema           int    `json:"schema_version"`
	MPC              string `json:"mpc,omitempty"`
	PullerCert       string `json:"puller_certificate_reference,omitempty"`
	PullerPin        string `json:"puller_certificate_sha256,omitempty"`
	CallbackReceipts bool   `json:"callback_receipts,omitempty"`
	// PullerUsername and PullerPassword, when set, also require a
	// digest-form UsernameToken in the PullRequest's ebms-role header:
	// the puller must know the shared password as well as hold the key.
	PullerUsername string `json:"puller_username,omitempty"`
	PullerPassword string `json:"puller_password_reference,omitempty"`
	// Channels, instead of the single channel above, serves several (at
	// most 32), each with the one certificate allowed to pull it. The
	// channel a PullRequest names picks the certificate its signature is
	// checked with; the top-level channel fields are then empty.
	Channels []Channel `json:"channels,omitempty"`
}

// Channel is one channel of a responder that serves several.
type Channel struct {
	MPC            string `json:"mpc"`
	PullerCert     string `json:"puller_certificate_reference"`
	PullerPin      string `json:"puller_certificate_sha256"`
	PullerUsername string `json:"puller_username,omitempty"`
	PullerPassword string `json:"puller_password_reference,omitempty"`
}

// MaxChannels bounds the channels one responder serves.
const MaxChannels = 32

func (c Config) pulls() bool { return len(c.channels()) > 0 }

func (c Config) channels() []Channel {
	if len(c.Channels) > 0 {
		return c.Channels
	}
	if c.MPC == "" && c.PullerCert == "" && c.PullerPin == "" && c.PullerUsername == "" && c.PullerPassword == "" {
		return nil
	}
	return []Channel{{MPC: c.MPC, PullerCert: c.PullerCert, PullerPin: c.PullerPin, PullerUsername: c.PullerUsername, PullerPassword: c.PullerPassword}}
}

var pinPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type Handler struct {
	engine *delivery.Service
	scope  store.Scope
	cfg    Config
	slots  chan struct{}
	now    func() time.Time

	mu      sync.Mutex
	offered map[string]time.Time
	// nonces holds UsernameToken nonces seen within their window, so a
	// token is accepted once.
	nonces map[string]time.Time
}

// MaxNonces bounds the UsernameToken nonces remembered at once; past it,
// pulls with tokens are refused as unavailable until older ones expire.
const MaxNonces = 65536

func New(engine *delivery.Service, scope store.Scope, cfg Config) (*Handler, error) {
	if cfg.Schema != 1 || engine == nil || engine.Custody == nil || !cfg.pulls() && !cfg.CallbackReceipts || len(cfg.Channels) > MaxChannels ||
		len(cfg.Channels) > 0 && (cfg.MPC != "" || cfg.PullerCert != "" || cfg.PullerPin != "" || cfg.PullerUsername != "" || cfg.PullerPassword != "") {
		return nil, ErrConfiguration
	}
	seen := map[string]bool{}
	for _, c := range cfg.channels() {
		if !secure.ValidAS4Token(c.MPC) || !secure.ValidAS2CertificateReference(c.PullerCert) || !pinPattern.MatchString(c.PullerPin) || seen[c.MPC] ||
			(c.PullerUsername == "") != (c.PullerPassword == "") || c.PullerUsername != "" && (!secure.ValidAS4Username(c.PullerUsername) ||
			!secure.ValidAS2CertificateReference(c.PullerPassword) || c.PullerPassword == c.PullerCert) {
			return nil, ErrConfiguration
		}
		seen[c.MPC] = true
	}
	return &Handler{engine: engine, scope: scope, cfg: cfg, slots: make(chan struct{}, 4), now: time.Now, offered: map[string]time.Time{}, nonces: map[string]time.Time{}}, nil
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func (h *Handler) signal(w http.ResponseWriter, refTo, code, description string) {
	body, err := secure.AS4ErrorEnvelope(secure.NewAS4MessageID("e"), stamp(h.now()), refTo, code, description)
	if err != nil {
		http.Error(w, "AS4 unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/soap+xml; charset=UTF-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	w.Write(body)
}

func unavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "30")
	http.Error(w, "AS4 temporarily unavailable", http.StatusServiceUnavailable)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != Path || r.URL.RawQuery != "" || r.TLS == nil || r.TLS.Version < secure.TLSConfig().MinVersion {
		http.Error(w, "AS4 endpoint unavailable", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "AS4 requires POST", http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > secure.MaxAS4Inbound {
		http.Error(w, "AS4 signal exceeds the limit", http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		unavailable(w)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, secure.MaxAS4Inbound))
	if err != nil {
		http.Error(w, "AS4 signal exceeds the limit", http.StatusRequestEntityTooLarge)
		return
	}
	envelope, err := signalEnvelope(r.Header.Get("Content-Type"), raw)
	if err != nil {
		h.signal(w, "", "EBMS:0004", "Other")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	switch kind, ref := secure.AS4SignalKind(envelope); kind {
	case "pull":
		h.pull(ctx, w, envelope)
	case "receipt":
		h.receipt(ctx, w, ref, envelope)
	case "error":
		// The partner refused an offered message; the delivery stays
		// ambiguous for an operator, and the signal promises nothing.
		log.Printf("AS4 pull responder: partner error signal for %q", ref)
		w.WriteHeader(http.StatusOK)
	default:
		h.signal(w, "", "EBMS:0004", "Other")
	}
}

// signalEnvelope accepts a bare SOAP 1.2 signal or a multipart message
// whose only part is the SOAP envelope.
func signalEnvelope(contentType string, body []byte) ([]byte, error) {
	media, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, err
	}
	if media == "application/soap+xml" {
		return body, nil
	}
	return secure.AS4ResponseEnvelope(contentType, body)
}

func (h *Handler) readPuller(c Channel) ([]byte, error) {
	cert, err := secure.ReadSecret(c.PullerCert, secure.MaxAS2Certificate)
	if err != nil {
		return nil, err
	}
	defer cert.Close()
	if secure.Digest(cert.Bytes) != c.PullerPin {
		return nil, secure.ErrAS4Trust
	}
	return append([]byte(nil), cert.Bytes...), nil
}

func (h *Handler) pull(ctx context.Context, w http.ResponseWriter, envelope []byte) {
	// The claimed channel only picks the certificate the request must be
	// signed with; with one channel that is always its certificate.
	channels := h.cfg.channels()
	var channel *Channel
	if len(channels) == 1 {
		channel = &channels[0]
	} else if mpc := secure.PeekAS4PullMPC(envelope); mpc != "" {
		for i := range channels {
			if channels[i].MPC == mpc {
				channel = &channels[i]
			}
		}
	}
	if channel == nil {
		h.signal(w, "", "EBMS:0101", "FailedAuthentication")
		return
	}
	cert, err := h.readPuller(*channel)
	if err != nil {
		unavailable(w)
		return
	}
	request, err := secure.VerifyAS4PullRequest(envelope, cert, channel.PullerPin, h.now())
	if err != nil {
		h.signal(w, "", "EBMS:0101", "FailedAuthentication")
		return
	}
	if request.MPC != channel.MPC {
		h.signal(w, request.MessageID, "EBMS:0006", "EmptyMessagePartitionChannel")
		return
	}
	if channel.PullerUsername != "" {
		password, err := secure.ReadSecret(channel.PullerPassword, secure.MaxAS4Password)
		if err != nil {
			unavailable(w)
			return
		}
		now := h.now()
		nonce, err := secure.VerifyAS4PullUsernameToken(envelope, channel.PullerUsername, password.Bytes, now)
		password.Close()
		if err != nil {
			h.signal(w, request.MessageID, "EBMS:0101", "FailedAuthentication")
			return
		}
		switch h.rememberNonce(channel.MPC+" "+nonce, now) {
		case nonceReplayed:
			h.signal(w, request.MessageID, "EBMS:0101", "FailedAuthentication")
			return
		case nonceFull:
			unavailable(w)
			return
		}
	}
	ids, err := h.engine.AS4PullOffers(ctx, h.scope, channel.MPC, channel.PullerPin, 100)
	if err != nil {
		h.transient(w, err)
		return
	}
	now := h.now()
	for _, id := range ids {
		if !h.take(id, now) {
			continue
		}
		offer, err := h.engine.OpenAS4Offer(ctx, h.scope, id, channel.MPC, channel.PullerPin)
		if errors.Is(err, store.ErrState) || errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			h.release(id)
			h.transient(w, err)
			return
		}
		defer offer.Close()
		w.Header().Set("Content-Type", offer.ContentType)
		w.Header().Set("MIME-Version", "1.0")
		w.Header().Set("Content-Length", strconv.FormatInt(offer.Size, 10))
		w.WriteHeader(http.StatusOK)
		if _, err = io.Copy(w, offer.Body); err != nil {
			// The puller may not have it: offer it again sooner.
			h.release(id)
		}
		return
	}
	h.signal(w, request.MessageID, "EBMS:0006", "EmptyMessagePartitionChannel")
}

const (
	nonceNew = iota
	nonceReplayed
	nonceFull
)

// rememberNonce records a UsernameToken nonce for the token window plus
// the allowed clock skew, refusing one already seen.
func (h *Handler) rememberNonce(nonce string, now time.Time) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if until, ok := h.nonces[nonce]; ok && now.Before(until) {
		return nonceReplayed
	}
	if len(h.nonces) >= MaxNonces {
		for n, until := range h.nonces {
			if !now.Before(until) {
				delete(h.nonces, n)
			}
		}
		if len(h.nonces) >= MaxNonces {
			return nonceFull
		}
	}
	h.nonces[nonce] = now.Add(secure.AS4UsernameTokenWindow + secure.AS4UsernameTokenSkew)
	return nonceNew
}

// take reserves an offer for HoldOffer unless it is already held.
func (h *Handler) take(id string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if at, ok := h.offered[id]; ok && now.Sub(at) < HoldOffer {
		return false
	}
	h.offered[id] = now
	return true
}

func (h *Handler) release(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.offered, id)
}

func (h *Handler) receipt(ctx context.Context, w http.ResponseWriter, ref string, envelope []byte) {
	id, err := "", delivery.ErrAS4PullReceipt
	for _, c := range h.cfg.channels() {
		if id, err = h.engine.AcceptAS4PullReceipt(ctx, h.scope, c.MPC, c.PullerPin, ref, envelope); !errors.Is(err, delivery.ErrAS4PullReceipt) {
			break
		}
	}
	if errors.Is(err, delivery.ErrAS4PullReceipt) && h.cfg.CallbackReceipts {
		// Not an offered message: perhaps a pushed one whose receipt the
		// partner posts back.
		id, err = h.engine.AcceptAS4CallbackReceipt(ctx, h.scope, ref, envelope)
	}
	switch {
	case errors.Is(err, delivery.ErrAS4PullReceipt):
		h.signal(w, "", "EBMS:0101", "FailedAuthentication")
	case err != nil:
		h.transient(w, err)
	default:
		h.release(id)
		w.WriteHeader(http.StatusOK)
	}
}

func (h *Handler) transient(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrForbidden) || errors.Is(err, store.ErrUnauthorized) {
		log.Printf("AS4 pull responder: the configured credential no longer has read and deliver authority")
	}
	unavailable(w)
}
