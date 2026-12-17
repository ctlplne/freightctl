package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// AS4ReceiveProfile is the only inbound AS4 profile: one-way push of one
// signed user message with one attachment, answered in the same HTTP
// response by a receipt signed with freightctl's pinned key.
const AS4ReceiveProfile = "freightctl-as4-receive-push-signed-nrr-v1"

// AS4ReceiveGzipProfile is the same exchange with an AS4-compressed
// payload: the sender gzipped the attachment before signing it, so
// payload_sha256 is the digest of the gzip bytes it signed, and the file
// holds the decompressed bytes, whose digest is stored_sha256.
const AS4ReceiveGzipProfile = "freightctl-as4-receive-push-signed-gzip-nrr-v1"

// AS4PullProfile and AS4PullGzipProfile are the same checks for a message
// freightctl collected with a signed PullRequest; the binding then names
// the message partition channel (MPC) it was pulled from, and the receipt
// travels back to the partner as a separate signal.
const (
	AS4PullProfile     = "freightctl-as4-receive-pull-signed-nrr-v1"
	AS4PullGzipProfile = "freightctl-as4-receive-pull-signed-gzip-nrr-v1"
)

// AS4InboundBinding is what one inbound message means: who sent what to
// whom under which agreement, the exact payload digest the sender signed,
// the pinned certificates and where the file is published. It excludes
// per-transmission details (signature ids, envelope bytes, timestamps), so
// a resend of the same message binds identically.
type AS4InboundBinding struct {
	Profile        string `json:"profile"`
	From           string `json:"from_party_id"`
	FromRole       string `json:"from_role"`
	To             string `json:"to_party_id"`
	ToRole         string `json:"to_role"`
	Agreement      string `json:"agreement"`
	Service        string `json:"service"`
	ServiceType    string `json:"service_type"`
	Action         string `json:"action"`
	ConversationID string `json:"conversation_id"`
	MessageID      string `json:"message_id"`
	PayloadMIME    string `json:"payload_mime_type"`
	PayloadSHA256  string `json:"payload_sha256"`
	// Compression and StoredSHA256 are set only under AS4ReceiveGzipProfile.
	// StoredSHA256 is learned while decompressing, so it is empty until the
	// attachment is staged.
	Compression  string `json:"compression_type,omitempty"`
	StoredSHA256 string `json:"stored_sha256,omitempty"`
	// MPC is set only under the pull profiles.
	MPC string `json:"mpc,omitempty"`
	// Encrypted payload only: the content cipher (aes128-gcm or
	// aes256-gcm) and this receiver's certificate it was decrypted with.
	Encryption    string `json:"payload_encryption,omitempty"`
	DecryptionPin string `json:"payload_decryption_certificate_sha256,omitempty"`
	SenderPin     string `json:"sender_certificate_sha256"`
	ReceiptPin    string `json:"receipt_certificate_sha256"`
	Target        string `json:"virtual_path"`
	StorageID     string `json:"storage_id"`
	Authority     int64  `json:"authority_revision"`
}

// Gzip reports whether the binding is one of the compressed profiles.
func (b AS4InboundBinding) Gzip() bool {
	return b.Profile == AS4ReceiveGzipProfile || b.Profile == AS4PullGzipProfile
}

// Pulled reports whether the binding is one of the pull profiles.
func (b AS4InboundBinding) Pulled() bool {
	return b.Profile == AS4PullProfile || b.Profile == AS4PullGzipProfile
}

// Key names the message by its sender, recipient and message id: the
// tracking number duplicate elimination works on.
func (b AS4InboundBinding) Key() string {
	return "as4-in-" + secure.Digest([]byte(b.From+"\x00"+b.To+"\x00"+secure.Digest([]byte(b.MessageID))))
}

// SameMessage reports whether a resend means exactly the same message. The
// authority revision and storage may have moved on since the first
// acceptance; everything the sender signed or the operator pinned may not.
func (b AS4InboundBinding) SameMessage(o AS4InboundBinding) bool {
	// The stored digest follows from the signed gzip bytes: the same signed
	// payload always decompresses to the same file.
	b.Authority, o.Authority, b.StorageID, o.StorageID, b.StoredSHA256, o.StoredSHA256 = 0, 0, "", "", "", ""
	return b == o
}

func (b AS4InboundBinding) BindMeaning(fileMeaning string) string {
	wire, _ := json.Marshal(b)
	return secure.Digest([]byte("as4-inbound-v1\x00" + fileMeaning + "\x00" + string(wire)))
}

// AS4InboundFileID derives the file id from the message key, so two
// concurrent or crash-interrupted deliveries of one message stage into the
// same object instead of leaving an unreferenced copy.
func AS4InboundFileID(scope Scope, key string) string {
	h := secure.Digest([]byte("freightctl-as4-inbound-file\x00" + scope.Tenant + "\x00" + scope.Partner + "\x00" + key))
	b := []byte(h[:32])
	b[12] = '8'                                                    // version 8: application-defined
	b[16] = "89ab"[strings.IndexByte("0123456789abcdef", b[16])%4] // RFC 9562 variant
	s := string(b)
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

// AS4ReceiptRecord is one signed receipt: the slip handed back for one
// transmission. Everything needed to show what was signed is kept; the
// signed bytes are returned to the sender, not stored.
type AS4ReceiptRecord struct {
	ReceiptID      string                `json:"receipt_message_id"`
	Timestamp      string                `json:"timestamp"`
	RefToMessageID string                `json:"ref_to_message_id"`
	References     []secure.AS4Reference `json:"references"`
	EnvelopeSHA256 string                `json:"envelope_sha256"`
	ReceiptSHA256  string                `json:"receipt_sha256"`
	ReceiptPin     string                `json:"receipt_certificate_sha256"`
	Duplicate      bool                  `json:"duplicate"`
	Authority      int64                 `json:"authority_revision"`
}

type AS4Inbound struct {
	Binding AS4InboundBinding `json:"binding"`
	File    File              `json:"file"`
	Held    bool              `json:"held"`
}

// LockAS4Inbound serialises everything that happens to one message key.
func (t *Transaction) LockAS4Inbound(ctx context.Context, key string) error {
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":as4-inbound:"+key)
	return err
}

func (t *Transaction) AS4Inbound(ctx context.Context, key string) (*AS4Inbound, error) {
	var evidence []byte
	err := t.Tx.QueryRow(ctx, `SELECT evidence FROM as4_inbound_messages WHERE request_key=$1 AND actor_id=$2`, key, t.Actor).Scan(&evidence)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var record AS4Inbound
	if json.Unmarshal(evidence, &record) != nil || record.Binding.Key() != key {
		return nil, ErrState
	}
	return &record, nil
}

// AS4Receipts lists the receipts signed for one message, oldest first.
func (t *Transaction) AS4Receipts(ctx context.Context, key string) ([]AS4ReceiptRecord, error) {
	rows, err := t.Tx.Query(ctx, `SELECT evidence FROM as4_inbound_receipts WHERE request_key=$1 AND actor_id=$2 ORDER BY sequence`, key, t.Actor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AS4ReceiptRecord
	for rows.Next() {
		var raw []byte
		var r AS4ReceiptRecord
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &r) != nil {
			return nil, ErrState
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *Transaction) AcceptAS4File(ctx context.Context, key, meaning string, f *File, binding AS4InboundBinding) error {
	if key != binding.Key() || !ValidID(binding.StorageID) || binding.Authority != t.AuthorityRevision || t.Root != "/" ||
		f.ID != AS4InboundFileID(t.Scope, key) {
		return ErrState
	}
	return t.accept(ctx, key, meaning, f, "", binding.StorageID, nil, &binding)
}

func (t *Transaction) SaveAS4Inbound(ctx context.Context, record *AS4Inbound) error {
	evidence, err := json.Marshal(record)
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "AS4InboundAccepted", record.File.ID, record)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO as4_inbound_messages(tenant_id,partner_id,actor_id,request_key,file_id,evidence,event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, record.Binding.Key(), record.File.ID, evidence, event)
	return err
}

// SaveAS4Receipt records one signed receipt as the next for its message.
func (t *Transaction) SaveAS4Receipt(ctx context.Context, record *AS4Inbound, receipt *AS4ReceiptRecord) error {
	evidence, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	var prior int
	if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM as4_inbound_receipts WHERE request_key=$1`, record.Binding.Key()).Scan(&prior); err != nil {
		return err
	}
	if (prior > 0) != receipt.Duplicate {
		return ErrState
	}
	if prior >= 32 {
		return ErrLimit
	}
	event, err := t.Append(ctx, "AS4ReceiptSigned", record.File.ID, receipt)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO as4_inbound_receipts(tenant_id,partner_id,actor_id,request_key,receipt_id,sequence,evidence,event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, record.Binding.Key(), receipt.ReceiptID,
		strconv.Itoa(prior+1), evidence, event)
	return err
}
