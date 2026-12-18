package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"regexp"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/pesit"
	"github.com/ctlplne/freightctl/internal/store"
)

// PeSIT send (P-PESIT-SEND): one accepted file written to one partner's
// PeSIT server (PeSIT version E, "hors SIT" profile) inside TLS 1.3, as a
// binary transfer of variable-length records with checkpoints. Think of a
// registered parcel handed over at a partner's counter: the clerk signs
// for exactly this many bytes in this many records (ACK(TRANS.END) with
// diagnostic 0 and the same counts), or the parcel is not delivered.
//
// The file name, transfer number and creation stamp are fixed when the
// delivery is created, so every attempt announces the same transfer. If the
// line drops after freightctl said "that is all" (TRANS.END) and before the
// signature came back, the outcome is unknown; reconciliation hands the
// same transfer over again, marked restarted, and the reviewed receiver
// contract says the partner then keeps one copy of the same bytes.

const pesitProfile = "freightctl-pesit-send-tls-v1"

// PeSITRequest is what an operator asks for: the partner's pinned TLS
// endpoint, both PeSIT identities, this side's password by reference, the
// file name and type the partner expects, the record length and the
// reviewed receiver contract. The password is never pinned in the
// definition: it has at most 8 characters, so a stored digest of it could
// be guessed by anyone who can read the definition.
type PeSITRequest struct {
	Destination       secure.PeSITDestination     `json:"destination"`
	RequesterID       string                      `json:"requester_id"`
	ServerID          string                      `json:"server_id"`
	PasswordReference string                      `json:"password_reference"`
	FileName          string                      `json:"file_name"`
	FileType          int                         `json:"file_type"`
	RecordLength      int                         `json:"record_length"`
	ReceiverContract  store.PeSITReceiverContract `json:"receiver_contract"`
}

// PeSITDefinition is the distinct schema14 profile: the request plus the
// transfer's fixed number (PI 13) and creation stamp (PI 51, AAMMJJhhmmss).
type PeSITDefinition struct {
	PeSITRequest
	TransferID int    `json:"transfer_id"`
	Created    string `json:"created"`
}

var (
	pesitIDPattern      = regexp.MustCompile(`^[!-~]([ -~]{0,22}[!-~])?$`)
	pesitFilePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
	pesitCreatedPattern = regexp.MustCompile(`^[0-9]{6}([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]$`)
)

func validPeSITContract(c store.PeSITReceiverContract) bool {
	return c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Confirmation == "ack-trans-end-counts" &&
		c.Duplicates == "resend-same-name-same-bytes" && c.Payload == "binary-exact-octets"
}

func (r *PeSITRequest) Valid() bool {
	return r != nil && r.Destination.Valid() && pesitIDPattern.MatchString(r.RequesterID) && pesitIDPattern.MatchString(r.ServerID) &&
		r.RequesterID != r.ServerID && secure.ValidAS2CertificateReference(r.PasswordReference) && r.PasswordReference != r.Destination.CAFile &&
		len(r.FileName) <= 76 && pesitFilePattern.MatchString(r.FileName) && r.FileType >= 0 && r.FileType <= 65535 &&
		r.RecordLength >= 1 && r.RecordLength <= 65527 && validPeSITContract(r.ReceiverContract)
}

func (d *PeSITDefinition) Valid(source store.File) bool {
	if d == nil || !d.PeSITRequest.Valid() || source.Size < 1 || d.TransferID < 1 || d.TransferID > 1<<24-1 || !pesitCreatedPattern.MatchString(d.Created) {
		return false
	}
	_, err := time.Parse("060102", d.Created[:6])
	return err == nil
}

// mintPeSITIdentity fixes the transfer's number and stamp after the
// replay check: a random number (PeSIT allows 1 to 16,777,215) and the
// database time to the second.
func mintPeSITIdentity(definition *Definition, now time.Time) {
	if definition.PeSIT == nil || definition.PeSIT.TransferID != 0 {
		return
	}
	definition.PeSIT.TransferID = 1 + rand.IntN(1<<24-1)
	definition.PeSIT.Created = now.UTC().Format("060102150405")
}

func pesitEffect(spec *Definition) *store.OutboundDispatchEffect {
	p := spec.PeSIT
	return &store.OutboundDispatchEffect{Protocol: "pesit", Address: p.Destination.Address, Filename: spec.Filename,
		FinalPath: fmt.Sprintf("%s|%d|%s", p.FileName, p.TransferID, p.Created),
		PeSIT: &store.OutboundPeSITEffect{Profile: pesitProfile, ServerName: p.Destination.ServerName, CASHA256: p.Destination.CASHA256,
			RequesterID: p.RequesterID, ServerID: p.ServerID, PasswordReference: secure.Digest([]byte(p.PasswordReference)),
			FileName: p.FileName, FileType: p.FileType, RecordLength: p.RecordLength, TransferID: p.TransferID, Created: p.Created,
			ReceiverContract: p.ReceiverContract}}
}

type pesitOutcome struct {
	Records    uint64 `json:"records"`
	SyncPoints uint32 `json:"sync_points"`
	Resent     bool   `json:"resent"`
	// ResumedAt is the partner's checkpoint a resend resumed after (0:
	// sent whole).
	ResumedAt uint32 `json:"resumed_at_checkpoint"`
	// When the partner's TLS certificate, as the connection that carried
	// the file saw it, stops being valid (RFC 3339, UTC, seconds): the
	// warning Attention gives before deliveries fail on it.
	ReceiverNotAfter string `json:"receiver_certificate_not_after,omitempty"`
}

func pesitReceipt(spec *Definition, o pesitOutcome, reconciled bool) json.RawMessage {
	p := spec.PeSIT
	value := map[string]any{"code": "pesit_trans_end_confirmed", "protocol": "pesit", "server_name": p.Destination.ServerName,
		"requester_id": p.RequesterID, "server_id": p.ServerID, "file_name": p.FileName, "transfer_id": p.TransferID, "created": p.Created,
		"size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "records": o.Records, "sync_points": o.SyncPoints,
		"resent": o.Resent, "resumed_at_checkpoint": o.ResumedAt, "reconciled": reconciled, "business_acceptance": "unknown"}
	if o.ReceiverNotAfter != "" {
		value["receiver_certificate_not_after"] = o.ReceiverNotAfter
	}
	result, _ := json.Marshal(value)
	return result
}

func historicalPeSITOutcome(raw json.RawMessage) (pesitOutcome, bool, error) {
	var h struct {
		pesitOutcome
		Reconciled *bool `json:"reconciled"`
	}
	if json.Unmarshal(raw, &h) != nil || h.Reconciled == nil || h.Records < 1 ||
		(h.ReceiverNotAfter != "" && !receiverNotAfterShape.MatchString(h.ReceiverNotAfter)) {
		return pesitOutcome{}, false, store.ErrState
	}
	return h.pesitOutcome, *h.Reconciled, nil
}

// readPeSITPassword reads this side's password: 1 to 8 printable ASCII
// characters (a trailing newline is ignored). Anything else is a changed
// trust reference: nothing is sent.
func readPeSITPassword(ref string) (*secure.Secret, []byte, error) {
	password, err := secure.ReadSecret(ref, 64)
	if err != nil {
		return nil, nil, secure.ErrOFTPTrust
	}
	value := bytes.TrimRight(password.Bytes, "\r\n")
	if len(value) < 1 || len(value) > 8 {
		password.Close()
		return nil, nil, secure.ErrOFTPTrust
	}
	for _, c := range value {
		if c < 0x21 || c > 0x7e {
			password.Close()
			return nil, nil, secure.ErrOFTPTrust
		}
	}
	return password, value, nil
}

// pesitAttempt is one connection's result.
type pesitAttempt struct {
	result *pesit.SendResult
	err    error
	// notAfter is when the partner's presented TLS certificate expires.
	notAfter time.Time
}

func runPeSITSend(ctx context.Context, spec *Definition, password []byte, source io.ReaderAt, check func() error, restarted bool) *pesitAttempt {
	p := spec.PeSIT
	a := &pesitAttempt{}
	if a.err = check(); a.err != nil {
		return a
	}
	conn, err := secure.DialPeSIT(ctx, p.Destination)
	if err != nil {
		a.err = err
		return a
	}
	defer conn.Close()
	a.notAfter = secure.PeerCertificateNotAfter(conn)
	cfg := pesit.InitiatorConfig{RequesterID: p.RequesterID, ServerID: p.ServerID, Password: password,
		SyncIntervalKB: 64, SyncWindow: 4, Timeout: 60 * time.Second}
	file := pesit.OutboundFile{FileName: p.FileName, FileType: uint16(p.FileType), TransferID: uint32(p.TransferID), Restarted: restarted,
		Created: p.Created, ArticleLength: p.RecordLength, Size: spec.Source.Size,
		Open: func(offset int64) io.Reader {
			return &guardedOFTP2Source{r: io.NewSectionReader(source, offset, spec.Source.Size-offset), check: check}
		}}
	a.result, a.err = pesit.Send(ctx, conn, cfg, file)
	return a
}

func (a *pesitAttempt) confirmed(spec *Definition) bool {
	return a.err == nil && a.result != nil && a.result.Stage == pesit.StageConfirm && a.result.Bytes == uint64(spec.Source.Size)
}

// pesitAmbiguous names why a send that committed its intent is not proven.
func pesitAmbiguous(a *pesitAttempt) json.RawMessage {
	value := map[string]any{}
	r := a.result
	switch {
	case errors.Is(a.err, secure.ErrOFTPTrust):
		value["code"] = "pesit_partner_identity_unverified"
	case r != nil && r.Refused:
		value["code"], value["stage"], value["diagnostic"] = "pesit_refused", r.Stage, r.Diagnostic.String()
	case r != nil && r.TransEndSent:
		value["code"] = "pesit_confirmation_missing"
	default:
		value["code"] = "pesit_send_incomplete"
	}
	if r != nil {
		value["bytes_sent"], value["sync_points"] = r.Bytes, r.SyncPoints
		if value["stage"] == nil {
			value["stage"] = r.Stage
		}
	}
	encoded, _ := json.Marshal(value)
	return encoded
}

// workPeSIT reads the password before anything leaves (a changed or
// invalid reference blocks the delivery with nothing sent), commits the
// send intent, then writes the file once. Only the partner's confirmed end
// of transfer with the same counts succeeds; anything else is ambiguous
// and reconciliation hands the same transfer over again.
func (s *Service) workPeSIT(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	password, value, err := readPeSITPassword(spec.PeSIT.PasswordReference)
	if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("pesit_trust_reference_changed"))
	}
	defer password.Close()
	if _, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("pesit_send_intent_committed")); err != nil {
		return nil, err
	}
	a := runPeSITSend(ctx, spec, value, source, check, false)
	if a.confirmed(spec) {
		return s.transition(ctx, scope, id, owner, fence, "succeeded",
			pesitReceipt(spec, pesitOutcome{Records: a.result.Articles, SyncPoints: a.result.SyncPoints, ReceiverNotAfter: receiverNotAfterText(a.notAfter)}, false))
	}
	if a.err != nil && !errors.Is(a.err, pesit.ErrRefused) && !errors.Is(a.err, secure.ErrOFTPTrust) {
		if cerr := check(); cerr != nil {
			return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation("pesit_send_authority_unconfirmed"))
		}
	}
	return s.transition(ctx, scope, id, owner, fence, "ambiguous", pesitAmbiguous(a))
}

// observePeSIT hands the identical transfer over again, marked restarted.
// The receiver contract promises that a resend under the same name leaves
// one copy of the same bytes, so a partner that already holds the file
// holds it once; one that does not receives it now. Only the confirmed end
// of transfer with the same counts resolves the delivery.
func (s *Service) observePeSIT(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, check func() error) (json.RawMessage, error) {
	_, source, err := s.Custody.Download(ctx, scope, d.FileID)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	password, value, err := readPeSITPassword(spec.PeSIT.PasswordReference)
	if err != nil {
		return nil, err
	}
	defer password.Close()
	a := runPeSITSend(ctx, spec, value, source, check, true)
	if !a.confirmed(spec) && a.result != nil && a.result.Refused && a.result.Stage == pesit.StageCreate {
		// A partner that will not restart this transfer (it may still be
		// tidying up the cut one) gets it again whole, under the same name
		// and number: the receiver contract says one copy of the same bytes
		// results either way.
		a = runPeSITSend(ctx, spec, value, source, check, false)
	}
	if !a.confirmed(spec) {
		if a.err == nil {
			a.err = fmt.Errorf("%w: %s", store.ErrState, pesitAmbiguous(a))
		}
		return nil, a.err
	}
	return pesitReceipt(spec, pesitOutcome{Records: a.result.Articles, SyncPoints: a.result.SyncPoints, Resent: true, ResumedAt: a.result.ResumedAt,
		ReceiverNotAfter: receiverNotAfterText(a.notAfter)}, true), nil
}

// PeSITAcknowledgements lists the messages a partner sent freightctl's
// PeSIT server about this delivery's transfer: its transfer number and the
// file's name as the partner files it (the last segment of file_name).
// They say what the partner's side did with the file; the delivery's own
// state and receipt are unchanged by them.
func (s *Service) PeSITAcknowledgements(ctx context.Context, scope store.Scope, id string) ([]store.PeSITMessage, error) {
	t, _, spec, err := s.begin(ctx, scope, id, false)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if spec.PeSIT == nil {
		return nil, ErrInput
	}
	name := spec.PeSIT.FileName
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	out, err := t.PeSITMessagesFor(ctx, int64(spec.PeSIT.TransferID), name)
	if err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}
