package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// OFTPReceiveProfile is the first inbound OFTP2 profile: a partner station
// sends its own unencrypted, uncompressed, unsigned virtual files straight
// to this station over TLS, and gets an end-to-end response, signed when
// it asks for one.
const OFTPReceiveProfile = "freightctl-oftp2-receive-tls-v1"

// OFTPReceiveCompressedProfile is the same exchange for a virtual file the
// partner compressed (SFIDCOMP 1, SFIDENV 1: CMS CompressedData with ZLIB,
// RFC 5024 §6.4). Custody keeps the decompressed original; the binding also
// names the transmitted envelope's size and SHA-256, because the signed
// EERP's hash covers "the transmitted Virtual File, i.e., not the hash of
// the original file" (§5.3.13).
const OFTPReceiveCompressedProfile = "freightctl-oftp2-receive-tls-cms-zlib-v1"

// OFTPCompressionCMSZlib names the compressed profile's file service.
const OFTPCompressionCMSZlib = "cms-zlib"

// OFTPReceiveSignedProfile is the exchange for a virtual file the partner
// signed (SFIDSEC 02, SFIDENV 1: CMS SignedData carrying the file). The
// signature is verified with the partner's certificate pinned in the
// agreement before the file is published; custody keeps the signed
// content, the record names the envelope and the signer pin.
const OFTPReceiveSignedProfile = "freightctl-oftp2-receive-tls-cms-signed-v1"

// OFTPSecurityCMSSigned names the signed profile's file service.
const OFTPSecurityCMSSigned = "cms-signed"

// OFTPReceiveEncryptedProfile is the exchange for a virtual file the
// partner encrypted to this station (SFIDSEC 01, SFIDENV 1: CMS
// EnvelopedData). It is decrypted with the station's own key (the EERP
// certificate, which must allow key encipherment) as it arrives; custody
// keeps the plaintext, the record names the envelope and the certificate.
const OFTPReceiveEncryptedProfile = "freightctl-oftp2-receive-tls-cms-enveloped-v1"

// OFTPSecurityCMSEncrypted names the encrypted profile's file service.
const OFTPSecurityCMSEncrypted = "cms-encrypted"

// OFTPReceiveLayeredProfile is the exchange for a virtual file with two or
// three file services at once. RFC 5024 §6.1 fixes their order: sign, then
// compress, then encrypt; so the outermost envelope is EnvelopedData, then
// CompressedData, then SignedData around the original. freightctl opens
// them in reverse, like unpacking nested boxes, and keeps the original.
const OFTPReceiveLayeredProfile = "freightctl-oftp2-receive-tls-cms-layered-v1"

// OFTPSecurityCMSSignedEncrypted names a file both signed and encrypted
// (SFIDSEC 03).
const OFTPSecurityCMSSignedEncrypted = "cms-signed-encrypted"

// OFTPInboundBinding is what one received virtual file means: the
// delivery note (originator, destination, dataset name, the sender's date
// and time stamp), how it travelled and where it is published. A resend of
// the same virtual file has the same key.
type OFTPInboundBinding struct {
	Profile     string `json:"profile"`
	StationCode string `json:"station_code"`
	PartnerCode string `json:"partner_code"`
	Originator  string `json:"originator"`
	Destination string `json:"destination"`
	Dataset     string `json:"dataset"`
	Date        string `json:"date"`
	Time        string `json:"time"`
	UserData    string `json:"user_data"`
	Format      string `json:"format"`
	Description string `json:"description"`
	CipherSuite int    `json:"cipher_suite"`
	SignedEERP  bool   `json:"signed_eerp"`
	// PayloadSHA256 and FileHash are learned while the octets arrive.
	// FileHash is the suite's hash the signed EERP carries (hex), empty
	// when the partner asked for an unsigned EERP.
	PayloadSHA256 string `json:"payload_sha256"`
	FileHash      string `json:"file_hash"`
	EERPPin       string `json:"eerp_certificate_sha256"`
	Target        string `json:"virtual_path"`
	StorageID     string `json:"storage_id"`
	Authority     int64  `json:"authority_revision"`
	// Compressed profile only: the file service and the transmitted
	// envelope (learned while the octets arrive).
	// F and V files: SFIDLRECL, the longest record announced. Fixed
	// records are stored back to back; variable records each behind a
	// 2-octet big-endian length (RFC 5024 §6.5).
	RecordLength int64 `json:"record_length,omitempty"`
	// Routed: the session partner routed this file from another
	// originating station (clearing centre); its EERP goes back through
	// the partner to that originator.
	Routed            bool   `json:"routed,omitempty"`
	Compression       string `json:"file_compression,omitempty"`
	Security          string `json:"file_security,omitempty"`
	SignerPin         string `json:"file_signer_certificate_sha256,omitempty"`
	DecryptionPin     string `json:"file_decryption_certificate_sha256,omitempty"`
	TransmittedSize   int64  `json:"transmitted_size_bytes,omitempty"`
	TransmittedSHA256 string `json:"transmitted_sha256,omitempty"`
}

// Key names the virtual file by its delivery note (RFC 5024 §1.5.2: the
// dataset name, date and time stamp, originator and destination identify a
// virtual file).
func (b OFTPInboundBinding) Key() string {
	return "oftp-in-" + secure.Digest([]byte(b.Originator+"\x00"+b.Destination+"\x00"+b.Dataset+"\x00"+b.Date+"\x00"+b.Time))
}

// SameFile reports whether two bindings describe the same virtual file as
// announced: the octets' digests, storage and authority may differ.
func (b OFTPInboundBinding) SameFile(o OFTPInboundBinding) bool {
	b.Authority, o.Authority, b.StorageID, o.StorageID = 0, 0, "", ""
	b.PayloadSHA256, o.PayloadSHA256, b.FileHash, o.FileHash = "", "", "", ""
	b.TransmittedSize, o.TransmittedSize, b.TransmittedSHA256, o.TransmittedSHA256 = 0, 0, "", ""
	return b == o
}

func (b OFTPInboundBinding) BindMeaning(fileMeaning string) string {
	wire, _ := json.Marshal(b)
	return secure.Digest([]byte("oftp-inbound-v1\x00" + fileMeaning + "\x00" + string(wire)))
}

// OFTPInboundFileID derives the file id from the virtual file key, so a
// retried transmission stages into the same object.
func OFTPInboundFileID(scope Scope, key string) string {
	h := secure.Digest([]byte("freightctl-oftp-inbound-file\x00" + scope.Tenant + "\x00" + scope.Partner + "\x00" + key))
	b := []byte(h[:32])
	b[12] = '8'
	b[16] = "89ab"[strings.IndexByte("0123456789abcdef", b[16])%4]
	s := string(b)
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

type OFTPInbound struct {
	Binding OFTPInboundBinding `json:"binding"`
	File    File               `json:"file"`
	Held    bool               `json:"held"`
	// Check is the held file's intake check state when its response is
	// owed: "released" (an EERP) or "rejected" (a NERP). Not stored.
	Check string `json:"-"`
}

// OFTPResponseRecord is an end-to-end response the partner acknowledged.
type OFTPResponseRecord struct {
	Command        string `json:"command"`
	ResponseSHA256 string `json:"response_sha256"`
	Signed         bool   `json:"signed"`
	EERPPin        string `json:"eerp_certificate_sha256"`
	SessionPartner string `json:"session_partner_code"`
	Authority      int64  `json:"authority_revision"`
}

// LockOFTPInbound serialises everything that happens to one virtual file.
func (t *Transaction) LockOFTPInbound(ctx context.Context, key string) error {
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":oftp-inbound:"+key)
	return err
}

func (t *Transaction) OFTPInbound(ctx context.Context, key string) (*OFTPInbound, error) {
	var evidence []byte
	err := t.Tx.QueryRow(ctx, `SELECT evidence FROM oftp_inbound_files WHERE request_key=$1 AND actor_id=$2`, key, t.Actor).Scan(&evidence)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var record OFTPInbound
	if json.Unmarshal(evidence, &record) != nil || record.Binding.Key() != key {
		return nil, ErrState
	}
	return &record, nil
}

// OFTPResponse returns the delivered response for one file.
func (t *Transaction) OFTPResponse(ctx context.Context, key string) (*OFTPResponseRecord, error) {
	var evidence []byte
	err := t.Tx.QueryRow(ctx, `SELECT evidence FROM oftp_inbound_responses WHERE request_key=$1 AND actor_id=$2`, key, t.Actor).Scan(&evidence)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var r OFTPResponseRecord
	if json.Unmarshal(evidence, &r) != nil {
		return nil, ErrState
	}
	return &r, nil
}

// OFTPResponsesOwed lists accepted files from partner to station whose
// end-to-end response the partner has not yet acknowledged, oldest key
// order, at most limit. A file held for intake checks owes nothing until
// its check is released (an EERP: it reached its destination) or
// rejected (a NERP: it never will).
func (t *Transaction) OFTPResponsesOwed(ctx context.Context, station, partner string, limit int) ([]OFTPInbound, error) {
	if limit < 1 || limit > 64 {
		return nil, ErrLimit
	}
	rows, err := t.Tx.Query(ctx, `SELECT m.evidence,coalesce(c.state,'') FROM oftp_inbound_files m
		LEFT JOIN file_checks c ON (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=(m.tenant_id,m.partner_id,m.actor_id,m.file_id)
		WHERE m.actor_id=$1
		AND m.evidence->'binding'->>'station_code'=$2 AND m.evidence->'binding'->>'partner_code'=$3
		AND NOT EXISTS(SELECT 1 FROM oftp_inbound_responses r WHERE (r.tenant_id,r.partner_id,r.request_key)=(m.tenant_id,m.partner_id,m.request_key))
		AND (m.evidence->'held'='false'::jsonb OR c.state IN ('released','rejected'))
		ORDER BY m.request_key LIMIT $4`, t.Actor, station, partner, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OFTPInbound
	for rows.Next() {
		var raw []byte
		var r OFTPInbound
		var check string
		if err = rows.Scan(&raw, &check); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &r) != nil {
			return nil, ErrState
		}
		if r.Held {
			r.Check = check
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *Transaction) AcceptOFTPFile(ctx context.Context, key, meaning string, f *File, binding OFTPInboundBinding) error {
	if key != binding.Key() || !ValidID(binding.StorageID) || binding.Authority != t.AuthorityRevision || t.Root != "/" ||
		f.ID != OFTPInboundFileID(t.Scope, key) {
		return ErrState
	}
	return t.accept(ctx, key, meaning, f, "", binding.StorageID, nil, &binding)
}

func (t *Transaction) SaveOFTPInbound(ctx context.Context, record *OFTPInbound) error {
	evidence, err := json.Marshal(record)
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "OFTPInboundAccepted", record.File.ID, record)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO oftp_inbound_files(tenant_id,partner_id,actor_id,request_key,file_id,evidence,event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, record.Binding.Key(), record.File.ID, evidence, event)
	return err
}

// SaveOFTPResponse records that the partner acknowledged the response.
func (t *Transaction) SaveOFTPResponse(ctx context.Context, record *OFTPInbound, response *OFTPResponseRecord) error {
	evidence, err := json.Marshal(response)
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "OFTPResponseDelivered", record.File.ID, response)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO oftp_inbound_responses(tenant_id,partner_id,actor_id,request_key,evidence,event_id)
		VALUES($1,$2,$3,$4,$5,$6)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, record.Binding.Key(), evidence, event)
	return err
}
