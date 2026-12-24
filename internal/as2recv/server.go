package as2recv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

var ErrConfiguration = errors.New("invalid protected AS2 receive configuration")

const ReceivePath = "/as2"

type Config struct {
	Schema                      int                           `json:"schema_version"`
	From                        string                        `json:"as2_from"`
	To                          string                        `json:"as2_to"`
	Directory                   string                        `json:"directory"`
	SenderCert                  string                        `json:"sender_certificate_reference"`
	SenderPin                   string                        `json:"sender_certificate_sha256"`
	RecipientCert               string                        `json:"recipient_certificate_reference"`
	RecipientKey                string                        `json:"recipient_key_reference"`
	RecipientPin                string                        `json:"recipient_certificate_sha256"`
	ReceiptCert                 string                        `json:"receipt_certificate_reference"`
	ReceiptKey                  string                        `json:"receipt_key_reference"`
	ReceiptPin                  string                        `json:"receipt_certificate_sha256"`
	EnvelopeProfile             secure.AS2EnvelopeProfile     `json:"envelope_profile,omitempty"`
	AsyncReceipt                *secure.AS2ReceiptDestination `json:"async_receipt,omitempty"`
	PreviousReceiptSigner       *PreviousReceiptSigner        `json:"previous_receipt_signer,omitempty"`
	PreviousMessageCertificates *PreviousMessageCertificates  `json:"previous_message_certificates,omitempty"`
}

type PreviousReceiptSigner struct {
	Certificate string `json:"certificate_reference"`
	Key         string `json:"key_reference"`
	Pin         string `json:"certificate_sha256"`
	SignUntil   string `json:"sign_until"`
}

type Handler struct {
	custody              *custody.Service
	scope                store.Scope
	actor                string
	authority            int64
	cfg                  Config
	signing              as2.ReceiptSigningPolicy
	previousMessageUntil time.Time
	callback             *custody.AS2InboundCallbackRoute
	arrivals
}

// arrivals keeps slow senders and working time apart (internal/admission).
// AS2 can only check a complete message, so a message is held in memory
// while it arrives, but only the part that has arrived.
type arrivals struct {
	door   *admission.Door   // messages on their way; a quarter at most from one address
	memory *admission.Memory // what they hold between them
	work   admission.Pool    // those being checked and stored
}

const (
	maxMessages = 32
	// Eight of the largest messages, or many small and slow ones.
	messageMemory  = 8 * secure.MaxAS2Envelope
	messagesAtWork = 2
	workWait       = 30 * time.Second
)

func newArrivals(memory int64) arrivals {
	return arrivals{door: admission.NewDoor(maxMessages), memory: admission.NewMemory(memory), work: admission.NewPool(messagesAtWork)}
}

// errBusy asks the sender to try again; nothing was kept of its message.
var errBusy = errors.New("receiver busy")

// receive reads one body of at most limit bytes and waits for its turn to be
// worked on. The caller calls done when it does not need the body any more.
func (a arrivals) receive(w http.ResponseWriter, r *http.Request, limit int64) (body []byte, done func(), err error) {
	leave, _ := a.door.Enter(a.door.Peer(r.RemoteAddr))
	if leave == nil {
		return nil, nil, errBusy
	}
	held, turn := a.memory.Hold(), admission.NewTurn(a.work)
	source := http.MaxBytesReader(w, r.Body, limit)
	done = func() {
		turn.GiveBack()
		secure.Clear(body)
		held.Release()
		_ = source.Close()
		leave()
	}
	body, err = io.ReadAll(held.Reader(source))
	if errors.Is(err, admission.ErrMemory) || err == nil && !turn.Take(r.Context(), workWait) {
		err = errBusy
	}
	if err != nil {
		done()
		return nil, nil, err
	}
	return body, done, nil
}

// refuseBody answers a body that could not be received.
func refuseBody(w http.ResponseWriter, err error, busy, tooLarge, incomplete string) {
	var limit *http.MaxBytesError
	switch {
	case errors.Is(err, errBusy):
		w.Header().Set("Retry-After", "5")
		http.Error(w, busy, http.StatusServiceUnavailable)
	case errors.As(err, &limit):
		http.Error(w, tooLarge, http.StatusRequestEntityTooLarge)
	default:
		http.Error(w, incomplete, http.StatusBadRequest)
	}
}

func New(ctx context.Context, service *custody.Service, scope store.Scope, cfg Config) (*Handler, error) {
	directory, err := vpath.Canonical(cfg.Directory)
	if cfg.Schema != 1 || !as2.ValidParty(cfg.From) || !as2.ValidParty(cfg.To) || cfg.From == cfg.To ||
		err != nil || directory != cfg.Directory || len(directory) > 768 || vpath.ControlPath(directory) || !cfg.EnvelopeProfile.Valid() ||
		service == nil || service.DB == nil || service.Disk == nil {
		return nil, ErrConfiguration
	}
	for _, ref := range []string{cfg.SenderCert, cfg.RecipientCert, cfg.RecipientKey, cfg.ReceiptCert, cfg.ReceiptKey} {
		if !secure.ValidAS2CertificateReference(ref) {
			return nil, ErrConfiguration
		}
	}
	for _, pin := range []string{cfg.SenderPin, cfg.RecipientPin, cfg.ReceiptPin} {
		if !validPin(pin) {
			return nil, ErrConfiguration
		}
	}
	signing := as2.ReceiptSigningPolicy{CurrentPin: cfg.ReceiptPin}
	if previous := cfg.PreviousReceiptSigner; previous != nil {
		until, ok := utcCutoff(previous.SignUntil)
		if !ok || !validPin(previous.Pin) || previous.Pin == cfg.ReceiptPin ||
			!secure.ValidAS2CertificateReference(previous.Certificate) || !secure.ValidAS2CertificateReference(previous.Key) {
			return nil, ErrConfiguration
		}
		signing.PreviousPin, signing.PreviousUntil = previous.Pin, until
	}
	var receiveUntil time.Time
	if previous := cfg.PreviousMessageCertificates; previous != nil {
		until, ok := utcCutoff(previous.ReceiveUntil)
		if !ok || !previous.MessageCertificates.valid() ||
			(previous.SenderPin == cfg.SenderPin && previous.RecipientPin == cfg.RecipientPin) {
			return nil, ErrConfiguration
		}
		receiveUntil = until
	}
	if cfg.AsyncReceipt != nil && !cfg.AsyncReceipt.Valid() {
		return nil, ErrConfiguration
	}
	t, err := service.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || !t.Has("write") || (cfg.AsyncReceipt != nil && !t.Has("deliver")) {
		return nil, store.ErrForbidden
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	h := &Handler{custody: service, scope: scope, actor: t.Actor, authority: t.AuthorityRevision, cfg: cfg,
		signing: signing, previousMessageUntil: receiveUntil, arrivals: newArrivals(messageMemory)}
	if cfg.AsyncReceipt != nil {
		h.callback = &custody.AS2InboundCallbackRoute{Destination: *cfg.AsyncReceipt, Actor: t.Actor, Authority: t.AuthorityRevision,
			From: cfg.From, To: cfg.To, Signing: signing}
	}
	return h, nil
}

func utcCutoff(value string) (time.Time, bool) {
	until, err := time.Parse(time.RFC3339, value)
	return until, err == nil && !until.IsZero() && until.UTC().Format(time.RFC3339) == value
}

func validPin(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := range len(value) {
		b := value[i]
		if !(b >= '0' && b <= '9') && !(b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != ReceivePath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.TLS == nil || r.TLS.Version < secure.TLSConfig().MinVersion {
		http.Error(w, "AS2 endpoint unavailable", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "AS2 requires POST", http.StatusMethodNotAllowed)
		return
	}
	headers, err := as2.ReadReceiveHeaders(r.Header)
	if err != nil {
		http.Error(w, "unsupported AS2 request", http.StatusBadRequest)
		return
	}
	if headers.From != h.cfg.From || headers.To != h.cfg.To {
		http.Error(w, "AS2 peer refused", http.StatusForbidden)
		return
	}
	if !as2.EnvelopeMedia(headers.ContentType, h.cfg.EnvelopeProfile) {
		http.Error(w, "unsupported AS2 envelope", http.StatusBadRequest)
		return
	}
	if headers.ReceiptURL != "" && (h.callback == nil || headers.ReceiptURL != h.callback.Destination.URL) {
		http.Error(w, "unconfigured AS2 receipt route", http.StatusBadRequest)
		return
	}
	if r.ContentLength > secure.MaxAS2Envelope {
		http.Error(w, "AS2 message exceeds the receive limit", http.StatusRequestEntityTooLarge)
		return
	}
	envelope, done, err := h.receive(w, r, secure.MaxAS2Envelope)
	if err != nil {
		refuseBody(w, err, "AS2 receiver busy", "AS2 message exceeds the receive limit", "incomplete AS2 request")
		return
	}
	defer done()
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	signed, observed, receiveUntil, err := h.open(ctx, envelope)
	if err != nil {
		if errors.Is(err, as2.ErrEncryptedMessage) || errors.Is(err, store.ErrForbidden) || errors.Is(err, store.ErrUnauthorized) {
			http.Error(w, "AS2 peer refused", http.StatusForbidden)
		} else {
			http.Error(w, "AS2 verification unavailable", http.StatusServiceUnavailable)
		}
		return
	}
	defer signed.Close()
	payload, payloadErr := as2.BinaryPayload(signed.Bytes)
	if int64(len(payload)) > h.custody.MaxFile {
		http.Error(w, "AS2 file exceeds the custody limit", http.StatusRequestEntityTooLarge)
		return
	}
	reply, err := h.record(ctx, headers, observed, payload, payloadErr != nil, receiveUntil)
	if err != nil {
		rejectAcceptance(w, err)
		return
	}
	defer secure.Clear(reply.Body)
	w.Header().Set("AS2-Version", "1.0")
	w.Header().Set("AS2-From", h.cfg.To)
	w.Header().Set("AS2-To", h.cfg.From)
	if headers.ReceiptURL != "" {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusAccepted)
		if http.NewResponseController(w).Flush() == nil {
			ack, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer done()
			if err := h.custody.AcknowledgeAS2Inbound(ack, h.scope, reply.OutcomeID, *h.callback); err != nil {
				log.Printf("AS2 callback job %s could not confirm its transport acknowledgment", reply.OutcomeID)
			}
		}
		return
	}
	w.Header().Set("Message-ID", "<"+reply.Receipt.ObjectID+"@freightctl.invalid>")
	w.Header().Set("Date", reply.Receipt.Date)
	w.Header().Set("MIME-Version", "1.0")
	w.Header().Set("Content-Type", reply.Receipt.ContentType)
	w.Header().Set("Content-Length", strconv.FormatInt(reply.Receipt.Size, 10))
	w.Write(reply.Body)
}

func (h *Handler) record(ctx context.Context, headers as2.ReceiveHeaders, observed as2.MessageObservation, payload []byte, rejected bool, receiveUntil time.Time) (*custody.AS2InboundReply, error) {
	profile := as2.ReceiveProfile
	var callbackRoute string
	if headers.ReceiptURL != "" {
		profile, callbackRoute = as2.AsyncReceiveProfile, h.callback.Digest()
	}
	wire, err := json.Marshal(struct {
		Profile      string
		Headers      as2.ReceiveHeaders
		EnvelopeHash string
	}{profile, headers, observed.EnvelopeSHA})
	if err != nil {
		return nil, err
	}
	id, _ := as2.MessageIDIdentity(headers.MessageID)
	binding := store.AS2InboundBinding{Profile: profile, From: headers.From, To: headers.To, RequestDate: headers.BindingDate(), MessageIDHash: secure.Digest([]byte(id)),
		RequestHash: secure.Digest(wire), EnvelopeHash: observed.EnvelopeSHA, MIChash: observed.EntitySHA,
		SenderPin: observed.SignerPin, RecipientPin: observed.RecipientPin, ReceiptPin: h.cfg.ReceiptPin,
		StorageID: h.custody.Disk.Identity(), Authority: h.authority, CallbackRoute: callbackRoute}
	binding.Target, err = vpath.Resolve(h.cfg.Directory, "/"+binding.Key()+".bin")
	if err != nil {
		return nil, err
	}
	expect := as2.ExpectedMDN{Schema: 1, OriginalMessageID: headers.MessageID, FinalRecipient: headers.To, ContentMIC: observed.EntitySHA, SignerPin: h.cfg.ReceiptPin}
	admission := custody.AS2ReceiveAdmission{OriginalID: headers.MessageID, PreviousReceiptPin: h.signing.PreviousPin, ReceiveUntil: receiveUntil}
	if rejected {
		var signRejection func(time.Time) (string, []byte, error)
		if callbackRoute == "" {
			signRejection = func(now time.Time) (string, []byte, error) { return h.signMDN(expect, now, false, true) }
		}
		return h.custody.RejectUnsupportedAS2(ctx, h.scope, h.actor, binding, admission, signRejection)
	}
	var sign func(time.Time, bool) (string, []byte, error)
	if callbackRoute == "" {
		sign = func(now time.Time, held bool) (string, []byte, error) { return h.signMDN(expect, now, held, false) }
	}
	return h.custody.AcceptAS2(ctx, h.scope, h.actor, binding, int64(len(payload)), secure.Digest(payload), bytes.NewReader(payload),
		admission, sign)
}

func (h *Handler) signMDN(expect as2.ExpectedMDN, now time.Time, held, rejected bool) (string, []byte, error) {
	if !h.signing.Allows(expect.SignerPin, now) || expect.FinalRecipient != h.cfg.To {
		return "", nil, store.ErrRevision
	}
	certificate, privateKey := h.cfg.ReceiptCert, h.cfg.ReceiptKey
	if expect.SignerPin == h.signing.PreviousPin {
		certificate, privateKey = h.cfg.PreviousReceiptSigner.Certificate, h.cfg.PreviousReceiptSigner.Key
	}
	cert, err := secure.ReadSecret(certificate, secure.MaxAS2Certificate)
	if err != nil {
		return "", nil, err
	}
	defer cert.Close()
	key, err := secure.ReadSecret(privateKey, secure.MaxAS2PrivateKey)
	if err != nil {
		return "", nil, err
	}
	defer key.Close()
	if rejected {
		return as2.SignUnsupportedPayloadMDN(expect, cert.Bytes, key.Bytes, now)
	}
	return as2.SignProcessedMDN(expect, cert.Bytes, key.Bytes, now, held)
}

func (h *Handler) ReceiptJob(ctx context.Context, action, fileID, messageID string, revision int64) (*store.AS2InboundCallback, error) {
	if h.callback == nil {
		return nil, ErrConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	outcomeID := fileID
	if messageID != "" {
		var err error
		outcomeID, err = h.receiptOutcome(ctx, messageID)
		if err != nil {
			return nil, err
		}
	}
	switch action {
	case "as2-inbound-mdn-status":
		return h.custody.AS2InboundCallbackStatus(ctx, h.scope, outcomeID, *h.callback)
	case "as2-inbound-mdn-cancel":
		return h.custody.CancelAS2InboundCallback(ctx, h.scope, outcomeID, *h.callback, revision)
	case "as2-inbound-mdn-work":
		return h.custody.WorkAS2InboundCallback(ctx, h.scope, outcomeID, *h.callback, h.signMDN)
	default:
		return nil, ErrConfiguration
	}
}

func (h *Handler) receiptOutcome(ctx context.Context, messageID string) (string, error) {
	id, ok := as2.MessageIDIdentity(messageID)
	if !ok {
		return "", ErrConfiguration
	}
	b := store.AS2InboundBinding{From: h.cfg.From, To: h.cfg.To, MessageIDHash: secure.Digest([]byte(id))}
	t, err := h.custody.DB.Begin(ctx, h.scope)
	if err != nil {
		return "", err
	}
	defer t.Tx.Rollback(ctx)
	outcome, err := t.AS2Inbound(ctx, b.Key())
	if err != nil {
		return "", err
	}
	return outcome.OutcomeID(), t.Tx.Commit(ctx)
}

func rejectAcceptance(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrRevision), errors.Is(err, store.ErrExists):
		http.Error(w, "AS2 message conflicts with a committed request or custody path", http.StatusConflict)
	case errors.Is(err, store.ErrForbidden), errors.Is(err, store.ErrUnauthorized):
		http.Error(w, "AS2 peer refused", http.StatusForbidden)
	default:
		http.Error(w, "AS2 durable acceptance unavailable", http.StatusServiceUnavailable)
	}
}
