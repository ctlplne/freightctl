// Package as4recv receives AS4 user messages pushed by one partner's access
// point (P-AS4-RECEIVE). It is the counter clerk: it checks the partner's
// seal against the pinned certificate before touching the parcel, hands the
// parcel to custody, and answers with a slip (receipt) signed by
// freightctl's own pinned key that repeats exactly the seals it checked.
//
// Two kinds of "no" go back to the partner. A permanent refusal (bad
// seal, wrong agreement, a different parcel under a used tracking number)
// is an ebMS Error signal: the partner's MSH records a failure and stops.
// A temporary problem (database or storage unavailable, busy) is a bare
// HTTP 503: the partner's reception awareness sends the same message
// again later, and duplicate elimination makes that safe.
package as4recv

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

var ErrConfiguration = errors.New("invalid protected AS4 receive configuration")

const ReceivePath = "/as4"

// Config is one partner agreement: who may push, to which of our party
// identities, under which agreement, service and action, whose certificate
// signs, and which of our keys signs the receipts.
type Config struct {
	Schema        int             `json:"schema_version"`
	From          secure.AS4Party `json:"from"`
	To            secure.AS4Party `json:"to"`
	Agreement     string          `json:"agreement"`
	Service       string          `json:"service"`
	ServiceType   string          `json:"service_type"`
	Action        string          `json:"action"`
	Directory     string          `json:"directory"`
	SenderCert    string          `json:"sender_certificate_reference"`
	SenderPin     string          `json:"sender_certificate_sha256"`
	ReceiptCert   string          `json:"receipt_certificate_reference"`
	ReceiptKey    string          `json:"receipt_key_reference"`
	ReceiptPin    string          `json:"receipt_certificate_sha256"`
	MaxConcurrent int             `json:"max_concurrent,omitempty"`
	// Pull, when set, makes this agreement also collectable with
	// freightctl as4-pull from the partner's channel.
	Pull *PullConfig `json:"pull,omitempty"`
	// ReceiptCallback, when set, is the partner's pinned MSH endpoint for
	// asynchronous receipts: a pushed message is answered with an empty
	// 202 and the signed receipt is posted there afterwards.
	ReceiptCallback *secure.AS4Destination `json:"receipt_callback,omitempty"`
	// Payload decryption, when set: pushed payloads encrypted to this
	// certificate (eDelivery AS4: AES-GCM, RSA-OAEP key transport) are
	// accepted and decrypted with its key; without it they are refused
	// (EBMS:0102). Unencrypted payloads are accepted either way.
	DecryptionCert string `json:"payload_decryption_certificate_reference,omitempty"`
	DecryptionKey  string `json:"payload_decryption_key_reference,omitempty"`
	DecryptionPin  string `json:"payload_decryption_certificate_sha256,omitempty"`
	// Agreements, instead of the single agreement above, serves several
	// on this listener (at most 32), each with its own parties,
	// collaboration, folder and pinned sender certificate. The message's
	// claimed sender picks the agreement whose certificate checks it;
	// then every field must match that agreement. The top-level
	// agreement fields are then empty, and pull is not used.
	Agreements []Agreement `json:"agreements,omitempty"`
}

// Agreement is one partner agreement of a listener that serves several.
type Agreement struct {
	From        secure.AS4Party `json:"from"`
	To          secure.AS4Party `json:"to"`
	Agreement   string          `json:"agreement"`
	Service     string          `json:"service"`
	ServiceType string          `json:"service_type"`
	Action      string          `json:"action"`
	Directory   string          `json:"directory"`
	SenderCert  string          `json:"sender_certificate_reference"`
	SenderPin   string          `json:"sender_certificate_sha256"`
}

// MaxAgreements bounds the agreements one listener serves.
const MaxAgreements = 32

func (c Config) agreements() []Agreement {
	if len(c.Agreements) > 0 {
		return c.Agreements
	}
	return []Agreement{{From: c.From, To: c.To, Agreement: c.Agreement, Service: c.Service, ServiceType: c.ServiceType, Action: c.Action,
		Directory: c.Directory, SenderCert: c.SenderCert, SenderPin: c.SenderPin}}
}

// choose picks the agreement whose pinned certificate checks a message:
// one that matches everything the message claims, else the first whose
// sender matches (the message then fails as a mismatch once verified),
// else none (it cannot be authenticated).
func (h *Handler) choose(envelope []byte) *Agreement {
	if len(h.agreements) == 1 {
		return &h.agreements[0]
	}
	r, ok := secure.PeekAS4Routing(envelope)
	if !ok {
		return nil
	}
	var bySender *Agreement
	for i := range h.agreements {
		a := &h.agreements[i]
		if a.From != r.From {
			continue
		}
		if a.To == r.To && a.Agreement == r.Agreement && a.Service == r.Service && a.ServiceType == r.ServiceType && a.Action == r.Action {
			return a
		}
		if bySender == nil {
			bySender = a
		}
	}
	return bySender
}

type Handler struct {
	custody    *custody.Service
	scope      store.Scope
	actor      string
	authority  int64
	cfg        Config
	agreements []Agreement
	door       *admission.Door   // messages on their way; a quarter at most from one address
	memory     *admission.Memory // what encrypted ones hold between them, as they arrive
	pulls      admission.Pool
	callbacks  chan struct{}
	now        func() time.Time
}

var pinPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validPin(value string) bool { return pinPattern.MatchString(value) }

func token(value string) bool { return secure.ValidAS4Token(value) }

// encryptedMemory is what encrypted messages may hold between them while
// they arrive and are opened: two of the largest, each as ciphertext and
// plaintext, or many small and slow ones. Other payloads go straight to the
// disk.
const encryptedMemory = 4 * secure.MaxAS4EncryptedPayload

func New(ctx context.Context, service *custody.Service, scope store.Scope, cfg Config) (*Handler, error) {
	if len(cfg.Agreements) > MaxAgreements || len(cfg.Agreements) > 0 && (cfg.From != (secure.AS4Party{}) || cfg.To != (secure.AS4Party{}) ||
		cfg.Agreement != "" || cfg.Service != "" || cfg.ServiceType != "" || cfg.Action != "" || cfg.Directory != "" || cfg.SenderCert != "" ||
		cfg.SenderPin != "" || cfg.Pull != nil) {
		return nil, ErrConfiguration
	}
	senders := map[string]bool{}
	routes, folders := map[Agreement]bool{}, map[string]bool{}
	for _, a := range cfg.agreements() {
		directory, err := vpath.Canonical(a.Directory)
		route := a
		route.Directory, route.SenderCert, route.SenderPin = "", "", ""
		if err != nil || directory != a.Directory || len(directory) > 768 || vpath.ControlPath(directory) ||
			!token(a.From.ID) || !token(a.From.Role) || !token(a.To.ID) || !token(a.To.Role) || a.From.ID == a.To.ID ||
			!token(a.Agreement) || !token(a.Service) || !token(a.ServiceType) || !token(a.Action) ||
			!validPin(a.SenderPin) || a.SenderPin == cfg.ReceiptPin || a.SenderPin == cfg.DecryptionPin || routes[route] ||
			len(cfg.Agreements) > 0 && folders[directory] {
			return nil, ErrConfiguration
		}
		routes[route], folders[directory] = true, true
		senders[a.SenderCert] = true
	}
	if cfg.Schema != 1 || !validPin(cfg.ReceiptPin) ||
		cfg.MaxConcurrent < 0 || cfg.MaxConcurrent > 1024 || cfg.Pull != nil && !cfg.Pull.valid() ||
		cfg.ReceiptCallback != nil && !cfg.ReceiptCallback.Valid() ||
		(cfg.DecryptionCert == "") != (cfg.DecryptionPin == "") || (cfg.DecryptionCert == "") != (cfg.DecryptionKey == "") ||
		cfg.DecryptionPin != "" && (!validPin(cfg.DecryptionPin) || cfg.DecryptionPin == cfg.SenderPin) ||
		service == nil || service.DB == nil || service.Disk == nil || service.MaxFile < 1 {
		return nil, ErrConfiguration
	}
	refs := []string{cfg.ReceiptCert, cfg.ReceiptKey}
	for ref := range senders {
		refs = append(refs, ref)
	}
	if cfg.Pull != nil {
		refs = append(refs, cfg.Pull.Destination.CAFile)
		if cfg.Pull.PasswordReference != "" {
			refs = append(refs, cfg.Pull.PasswordReference)
		}
	}
	if cfg.ReceiptCallback != nil {
		refs = append(refs, cfg.ReceiptCallback.CAFile)
	}
	if cfg.DecryptionCert != "" {
		refs = append(refs, cfg.DecryptionCert, cfg.DecryptionKey)
	}
	for i, ref := range refs {
		if !secure.ValidAS2CertificateReference(ref) {
			return nil, ErrConfiguration
		}
		for _, other := range refs[:i] {
			if ref == other {
				return nil, ErrConfiguration
			}
		}
	}
	t, err := service.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || !t.Has("write") {
		return nil, store.ErrForbidden
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	places := cfg.MaxConcurrent
	if places == 0 {
		places = 32
	}
	return &Handler{custody: service, scope: scope, actor: t.Actor, authority: t.AuthorityRevision, cfg: cfg, agreements: cfg.agreements(),
		door: admission.NewDoor(places), memory: admission.NewMemory(encryptedMemory), pulls: admission.NewPool(2), callbacks: make(chan struct{}, 16), now: time.Now}, nil
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// refuse answers with an ebMS Error signal. HTTP 200 carries it because it
// is an ebMS message, not a transport failure.
func (h *Handler) refuse(w http.ResponseWriter, refTo, code, description string) {
	body, err := secure.AS4ErrorEnvelope(secure.NewAS4MessageID("e"), stamp(h.now()), refTo, code, description)
	if err != nil {
		http.Error(w, "AS4 receive unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/soap+xml; charset=UTF-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	w.Write(body)
}

func unavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "30")
	http.Error(w, "AS4 receive temporarily unavailable", http.StatusServiceUnavailable)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != ReceivePath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.TLS == nil || r.TLS.Version < secure.TLSConfig().MinVersion {
		http.Error(w, "AS4 endpoint unavailable", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "AS4 requires POST", http.StatusMethodNotAllowed)
		return
	}
	limit := h.custody.MaxFile + secure.MaxAS4Inbound + 16<<10
	if r.ContentLength < 1 {
		http.Error(w, "AS4 request length required", http.StatusLengthRequired)
		return
	}
	if r.ContentLength > limit {
		http.Error(w, "AS4 message exceeds the receive limit", http.StatusRequestEntityTooLarge)
		return
	}
	leave, _ := h.door.Enter(h.door.Peer(r.RemoteAddr))
	if leave == nil {
		unavailable(w)
		return
	}
	defer leave()
	body := http.MaxBytesReader(w, r.Body, r.ContentLength)
	defer body.Close()
	request, err := secure.OpenAS4Request(r.Header.Get("Content-Type"), body)
	if err != nil {
		h.refuse(w, "", "EBMS:0004", "Other")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	o := h.processOpened(ctx, request, r.ContentLength, limit, "")
	switch {
	case o.code != "":
		h.refuse(w, o.refTo, o.code, o.description)
	case o.err != nil:
		h.transient(w, o.err)
	case h.cfg.ReceiptCallback != nil:
		// Asynchronous receipt: the message is committed; acknowledge the
		// request now and send the signed receipt to the partner's own
		// endpoint once this exchange has finished, so the partner already
		// counts the message as sent and waiting. If that fails, the
		// partner's reception awareness sends the message again and the
		// resend is answered with a new receipt.
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusAccepted)
		http.NewResponseController(w).Flush()
		select {
		case h.callbacks <- struct{}{}:
			go func() {
				defer func() { <-h.callbacks }()
				time.Sleep(CallbackDelay)
				h.callback(o)
			}()
		default:
			// Every callback slot is busy: send it now, in this request.
			h.callback(o)
		}
	default:
		defer secure.Clear(o.receipt)
		w.Header().Set("Content-Type", "application/soap+xml; charset=UTF-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(o.receipt)))
		w.WriteHeader(http.StatusOK)
		w.Write(o.receipt)
	}
}

// outcome is what one inbound user message came to: a signed receipt, an
// ebMS refusal (code, the message it names, a short description), or a
// temporary failure with nothing committed.
type outcome struct {
	receipt     []byte
	receiptID   string
	messageID   string
	duplicate   bool
	code, refTo string
	description string
	err         error
}

func refused(refTo, code, description string) outcome {
	return outcome{code: code, refTo: refTo, description: description}
}

// processOpened checks one opened user message and, if it passes, stores it
// (or recognises a resend) and signs the receipt. mpc is empty for a push;
// for a pull it is the channel that was pulled, which the message must name.
// wire is the message's length on the wire when known (otherwise -1) and
// limit the most bytes it may take.
func (h *Handler) processOpened(ctx context.Context, request *secure.AS4Request, wire, limit int64, mpc string) outcome {
	agreement := h.choose(request.Envelope)
	if agreement == nil {
		return refused("", "EBMS:0101", "FailedAuthentication")
	}
	cert, err := secure.ReadSecret(agreement.SenderCert, secure.MaxAS2Certificate)
	if err != nil {
		return outcome{err: err}
	}
	var m *secure.AS4Inbound
	encrypted := secure.AS4PayloadEncrypted(request.Envelope)
	if encrypted && h.cfg.DecryptionCert == "" {
		cert.Close()
		return refused("", "EBMS:0102", "FailedDecryption")
	}
	if encrypted && mpc != "" {
		m, err = secure.VerifyAS4PulledEncryptedUserMessage(request.Envelope, request.AttachmentID, cert.Bytes, agreement.SenderPin, mpc, h.now())
	} else if encrypted {
		m, err = secure.VerifyAS4EncryptedUserMessage(request.Envelope, request.AttachmentID, cert.Bytes, agreement.SenderPin, h.now())
	} else if mpc == "" {
		m, err = secure.VerifyAS4UserMessage(request.Envelope, request.AttachmentID, cert.Bytes, agreement.SenderPin, h.now())
	} else {
		m, err = secure.VerifyAS4PulledUserMessage(request.Envelope, request.AttachmentID, cert.Bytes, agreement.SenderPin, mpc, h.now())
	}
	cert.Close()
	if err != nil {
		return refused("", "EBMS:0101", "FailedAuthentication")
	}
	if m.From != agreement.From || m.To != agreement.To || m.Agreement != agreement.Agreement || m.Service != agreement.Service ||
		m.ServiceType != agreement.ServiceType || m.Action != agreement.Action {
		return refused(m.MessageID, "EBMS:0010", "ProcessingModeMismatch")
	}
	// A compressed payload travels as one gzip member in an application/gzip
	// part; the part type and the signed CompressionType must agree.
	plain, gzip := store.AS4ReceiveProfile, store.AS4ReceiveGzipProfile
	if mpc != "" {
		plain, gzip = store.AS4PullProfile, store.AS4PullGzipProfile
	}
	profile, bound := plain, h.custody.MaxFile
	if wire > 0 {
		bound = min(wire, h.custody.MaxFile)
	}
	// An encrypted payload is opened now, after the sender's signature
	// verified and before anything reaches custody: the plaintext is what
	// the signature covers.
	var decrypted *secure.AS4Decrypted
	if encrypted {
		held := h.memory.Hold()
		defer held.Release()
		if decrypted, err = h.decrypt(request, held); err != nil {
			if errors.Is(err, secure.ErrAS4Decryption) {
				return refused(m.MessageID, "EBMS:0102", "FailedDecryption")
			}
			return outcome{err: err, messageID: m.MessageID}
		}
		defer decrypted.Plain.Close()
		request.Attachment, request.AttachmentType = bytes.NewReader(decrypted.Plain.Bytes), decrypted.MimeType
		if wire > 0 {
			wire = int64(len(decrypted.Plain.Bytes))
		}
	}
	if compressed := m.PayloadCompression == secure.AS4Gzip; compressed != (request.AttachmentType == secure.AS4Gzip) {
		return refused(m.MessageID, "EBMS:0303", "DecompressionFailure")
	} else if compressed {
		profile, bound = gzip, h.custody.MaxFile
	}
	b := store.AS4InboundBinding{Profile: profile, Compression: m.PayloadCompression, From: m.From.ID, FromRole: m.From.Role, To: m.To.ID, ToRole: m.To.Role,
		Agreement: m.Agreement, Service: m.Service, ServiceType: m.ServiceType, Action: m.Action, ConversationID: m.ConversationID,
		MessageID: m.MessageID, PayloadMIME: m.PayloadMIME, PayloadSHA256: m.PayloadSHA256, MPC: mpc, SenderPin: agreement.SenderPin,
		ReceiptPin: h.cfg.ReceiptPin, StorageID: h.custody.Disk.Identity(), Authority: h.authority}
	if decrypted != nil {
		b.Encryption, b.DecryptionPin = decrypted.Algorithm, h.cfg.DecryptionPin
	}
	if b.Target, err = vpath.Resolve(agreement.Directory, "/"+b.Key()+".bin"); err != nil {
		return refused(m.MessageID, "EBMS:0004", "Other")
	}
	var receiptID string
	sign := h.signer(m, &receiptID)
	seen, err := h.custody.AS4InboundSeen(ctx, h.scope, h.actor, b)
	var reply *custody.AS4InboundReply
	switch {
	case errors.Is(err, store.ErrConflict):
		return refused(m.MessageID, "EBMS:0004", "Other")
	case err != nil:
		return outcome{err: err, messageID: m.MessageID}
	case seen:
		// The parcel is already logged: weigh and fingerprint this copy
		// without keeping it, then stamp another slip.
		if err = drain(request, m.PayloadSHA256, limit); errors.Is(err, custody.ErrIntegrity) || errors.Is(err, secure.ErrAS4Message) {
			return refused(m.MessageID, "EBMS:0101", "FailedAuthentication")
		} else if err != nil {
			return outcome{err: err, messageID: m.MessageID}
		}
		reply, err = h.custody.AnswerAS4Duplicate(ctx, h.scope, h.actor, b, sign)
	default:
		var size int64
		var stored string
		size, stored, err = h.custody.StageAS4Attachment(ctx, h.scope, h.actor, b, bound, request.Attachment, request.Finish)
		if errors.Is(err, custody.ErrIntegrity) || errors.Is(err, secure.ErrAS4Message) {
			return refused(m.MessageID, "EBMS:0101", "FailedAuthentication")
		}
		if errors.Is(err, custody.ErrDecompression) {
			return refused(m.MessageID, "EBMS:0303", "DecompressionFailure")
		}
		if err == nil {
			if b.Gzip() {
				b.StoredSHA256 = stored
			}
			reply, err = h.custody.AcceptAS4(ctx, h.scope, h.actor, b, size, sign)
		}
	}
	if errors.Is(err, store.ErrConflict) || errors.Is(err, custody.ErrFileLimit) {
		// Sending it again would not help: it is another message under a
		// known identity, or larger than any file this receiver takes.
		return refused(m.MessageID, "EBMS:0004", "Other")
	}
	if err != nil {
		return outcome{err: err, messageID: m.MessageID}
	}
	return outcome{receipt: reply.Receipt, receiptID: receiptID, messageID: m.MessageID, duplicate: reply.Duplicate}
}

// decrypt reads the encrypted payload part (bounded) and opens it with this
// receiver's decryption key, read for every message.
func (h *Handler) decrypt(request *secure.AS4Request, held *admission.Held) (*secure.AS4Decrypted, error) {
	// The ciphertext is not secret; the plaintext is opened into protected
	// memory of exactly its size.
	limit := min(h.custody.MaxFile, secure.MaxAS4EncryptedPayload) + 28
	sealed, err := io.ReadAll(held.Reader(io.LimitReader(request.Attachment, limit+1)))
	if err != nil {
		return nil, err
	}
	if int64(len(sealed)) > limit {
		return nil, secure.ErrAS4Decryption
	}
	if err = held.Take(len(sealed)); err != nil { // for the plaintext
		return nil, err
	}
	cert, err := secure.ReadSecret(h.cfg.DecryptionCert, secure.MaxAS2Certificate)
	if err != nil {
		return nil, err
	}
	defer cert.Close()
	key, err := secure.ReadSecret(h.cfg.DecryptionKey, secure.MaxAS2PrivateKey)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	return secure.OpenAS4EncryptedAttachment(request.Envelope, request.AttachmentID, sealed, cert.Bytes, key.Bytes, h.cfg.DecryptionPin, h.now())
}

// CallbackDelay is how long after acknowledging a pushed message the
// asynchronous receipt is posted.
var CallbackDelay = time.Second

func (h *Handler) callback(o outcome) {
	defer secure.Clear(o.receipt)
	ctx, cancel := context.WithTimeout(egress.Configured(context.Background()), time.Minute)
	defer cancel()
	if err := secure.PostAS4Signal(ctx, *h.cfg.ReceiptCallback, o.receipt); err != nil {
		log.Printf("AS4 receive: callback receipt %s for %s not confirmed: %v", o.receiptID, o.messageID, err)
	}
}

func (h *Handler) transient(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrForbidden) || errors.Is(err, store.ErrUnauthorized) {
		log.Printf("AS4 receive refused: the configured credential no longer has write authority")
	}
	unavailable(w)
}

func drain(request *secure.AS4Request, want string, limit int64) error {
	hash := secure.NewDigest()
	n, err := io.Copy(hash, io.LimitReader(request.Attachment, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return custody.ErrFileLimit
	}
	if err = request.Finish(); err != nil {
		return err
	}
	if n < 1 || hex.EncodeToString(hash.Sum(nil)) != want {
		return custody.ErrIntegrity
	}
	return nil
}

// signer signs receipts for this transmission with the pinned receipt key,
// read when the receipt is signed so a changed key file is caught then.
func (h *Handler) signer(m *secure.AS4Inbound, signed *string) custody.AS4Sign {
	return func(now time.Time, duplicate bool) (*store.AS4ReceiptRecord, []byte, error) {
		cert, err := secure.ReadSecret(h.cfg.ReceiptCert, secure.MaxAS2Certificate)
		if err != nil {
			return nil, nil, err
		}
		defer cert.Close()
		key, err := secure.ReadSecret(h.cfg.ReceiptKey, secure.MaxAS2PrivateKey)
		if err != nil {
			return nil, nil, err
		}
		defer key.Close()
		id, ts := secure.NewAS4MessageID("r"), stamp(now)
		body, err := secure.SignAS4Receipt(id, ts, m.MessageID, m.References, cert.Bytes, key.Bytes, h.cfg.ReceiptPin, now)
		if err != nil {
			return nil, nil, err
		}
		*signed = id
		return &store.AS4ReceiptRecord{ReceiptID: id, Timestamp: ts, RefToMessageID: m.MessageID, References: m.References,
			EnvelopeSHA256: m.EnvelopeSHA256, ReceiptSHA256: secure.Digest(body), ReceiptPin: h.cfg.ReceiptPin,
			Duplicate: duplicate, Authority: h.authority}, body, nil
	}
}
