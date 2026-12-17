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

// PeSITReceiveProfile is the first inbound PeSIT profile: a partner's
// requester connects over TLS 1.3 ("hors SIT" profile, PeSIT version E),
// writes binary files to this server, and hears "received" (ACK(TRANS.END)
// with diagnostic 0) only once the file is accepted durably.
const PeSITReceiveProfile = "freightctl-pesit-receive-tls-v1"

// PeSITPullProfile is a file freightctl read from a partner's PeSIT server
// (SELECT/READ, freightctl the requester), kept before it told the server
// the transfer was complete. RequesterID is then freightctl's identity and
// ServerID the partner's; FileName is the partner's name for the file
// (/-separated segments) and the published name its last segment.
const PeSITPullProfile = "freightctl-pesit-pull-tls-v1"

// PeSITInboundBinding is what one received file means: who sent it to
// whom, under which transfer id and file name, and how its records
// travelled. A resend of the same transfer has the same key.
type PeSITInboundBinding struct {
	Profile     string `json:"profile"`
	ServerID    string `json:"server_id"`
	RequesterID string `json:"requester_id"`
	FileName    string `json:"file_name"`
	FileType    int    `json:"file_type"`
	// TransferID is the requester's PI 13; Created its PI 51
	// (AAMMJJhhmmss), empty when it sent none.
	TransferID int64  `json:"transfer_id"`
	Created    string `json:"created"`
	// DataCode is PI 16 (2: binary). ArticleFormat is "fixed" or
	// "variable" (PI 31) and ArticleLength the announced (maximum) record
	// length (PI 32). Binary records are stored back to back.
	DataCode      int    `json:"data_code"`
	ArticleFormat string `json:"article_format"`
	ArticleLength int    `json:"article_length"`
	// Articles and PayloadSHA256 are learned while the data arrives.
	Articles      int64  `json:"articles"`
	PayloadSHA256 string `json:"payload_sha256"`
	Target        string `json:"virtual_path"`
	StorageID     string `json:"storage_id"`
	Authority     int64  `json:"authority_revision"`
}

// Key names the transfer: the requester, the server, the file name, the
// requester's transfer id and its creation stamp.
func (b PeSITInboundBinding) Key() string {
	return "pesit-in-" + secure.Digest([]byte(b.RequesterID+"\x00"+b.ServerID+"\x00"+b.FileName+"\x00"+
		strconv.FormatInt(b.TransferID, 10)+"\x00"+b.Created))
}

// RestartKey names the transfer across a restart: the requester, the
// server, the file name and the transfer number (a restarted transfer
// keeps its number, PeSIT E PI 13; its creation stamp may differ).
func (b PeSITInboundBinding) RestartKey() string {
	return "pesit-restart-" + secure.Digest([]byte(b.RequesterID+"\x00"+b.ServerID+"\x00"+b.FileName+"\x00"+strconv.FormatInt(b.TransferID, 10)))
}

// SameFile reports whether two bindings announce the same transfer.
func (b PeSITInboundBinding) SameFile(o PeSITInboundBinding) bool {
	b.Authority, o.Authority, b.StorageID, o.StorageID = 0, 0, "", ""
	b.PayloadSHA256, o.PayloadSHA256, b.Articles, o.Articles = "", "", 0, 0
	return b == o
}

func (b PeSITInboundBinding) BindMeaning(fileMeaning string) string {
	wire, _ := json.Marshal(b)
	return secure.Digest([]byte("pesit-inbound-v1\x00" + fileMeaning + "\x00" + string(wire)))
}

// PeSITInboundFileID derives the file id from the transfer key, so a
// resent transfer stages into the same object.
func PeSITInboundFileID(scope Scope, key string) string {
	h := secure.Digest([]byte("freightctl-pesit-inbound-file\x00" + scope.Tenant + "\x00" + scope.Partner + "\x00" + key))
	b := []byte(h[:32])
	b[12] = '8'
	b[16] = "89ab"[strings.IndexByte("0123456789abcdef", b[16])%4]
	s := string(b)
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

type PeSITInbound struct {
	Binding PeSITInboundBinding `json:"binding"`
	File    File                `json:"file"`
	Held    bool                `json:"held"`
}

// LockPeSITInbound serialises everything that happens to one transfer.
func (t *Transaction) LockPeSITInbound(ctx context.Context, key string) error {
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":pesit-inbound:"+key)
	return err
}

func (t *Transaction) PeSITInbound(ctx context.Context, key string) (*PeSITInbound, error) {
	var evidence []byte
	err := t.Tx.QueryRow(ctx, `SELECT evidence FROM pesit_inbound_files WHERE request_key=$1 AND actor_id=$2`, key, t.Actor).Scan(&evidence)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var record PeSITInbound
	if json.Unmarshal(evidence, &record) != nil || record.Binding.Key() != key {
		return nil, ErrState
	}
	return &record, nil
}

func (t *Transaction) AcceptPeSITFile(ctx context.Context, key, meaning string, f *File, binding PeSITInboundBinding) error {
	if key != binding.Key() || !ValidID(binding.StorageID) || binding.Authority != t.AuthorityRevision || t.Root != "/" ||
		f.ID != PeSITInboundFileID(t.Scope, key) {
		return ErrState
	}
	return t.accept(ctx, key, meaning, f, "", binding.StorageID, nil, &binding)
}

func (t *Transaction) SavePeSITInbound(ctx context.Context, record *PeSITInbound) error {
	evidence, err := json.Marshal(record)
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "PeSITInboundAccepted", record.File.ID, record)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO pesit_inbound_files(tenant_id,partner_id,actor_id,request_key,file_id,evidence,event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, record.Binding.Key(), record.File.ID, evidence, event)
	return err
}

// PeSITServeReadProfile is a file a partner read from freightctl's PeSIT
// server (SELECT/READ, the partner the requester): recorded once the
// partner's end-of-transfer counts matched what was sent.
const PeSITServeReadProfile = "freightctl-pesit-serve-read-tls-v1"

// PeSITCollection is one completed read: who read which file revision
// under which transfer, and the counts it confirmed.
type PeSITCollection struct {
	Profile     string `json:"profile"`
	ServerID    string `json:"server_id"`
	RequesterID string `json:"requester_id"`
	FileName    string `json:"file_name"`
	FileType    int    `json:"file_type"`
	TransferID  int64  `json:"transfer_id"`
	Created     string `json:"created"`
	Path        string `json:"virtual_path"`
	FileID      string `json:"file_id"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256"`
	Records     int64  `json:"records"`
	Authority   int64  `json:"authority_revision"`
}

func (c PeSITCollection) Key() string {
	return "pesit-out-" + secure.Digest([]byte(c.RequesterID+"\x00"+c.ServerID+"\x00"+c.FileName+"\x00"+
		strconv.FormatInt(c.TransferID, 10)+"\x00"+c.Created))
}

// SavePeSITCollection records a completed read with its event.
func (t *Transaction) SavePeSITCollection(ctx context.Context, c *PeSITCollection) error {
	if c.Authority != t.AuthorityRevision || t.Root != "/" {
		return ErrState
	}
	evidence, err := json.Marshal(c)
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "PeSITFileCollected", c.FileID, c)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO pesit_outbound_collections(tenant_id,partner_id,actor_id,request_key,file_id,evidence,event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, c.Key(), c.FileID, evidence, event)
	return err
}

// PeSITMessageProfile is a message a partner sent to freightctl's PeSIT
// server, such as an end-to-end acknowledgement of a file freightctl sent.
const PeSITMessageProfile = "freightctl-pesit-message-tls-v1"

// PeSITMessage is one received message. Its text is untrusted partner
// data: kept as its SHA-256 and at most 2,048 printable characters.
type PeSITMessage struct {
	Profile     string `json:"profile"`
	RequesterID string `json:"requester_id"`
	ServerID    string `json:"server_id"`
	FileName    string `json:"file_name"`
	FileType    int    `json:"file_type"`
	TransferID  int64  `json:"transfer_id"`
	Created     string `json:"created"`
	TextSHA256  string `json:"text_sha256"`
	TextBytes   int    `json:"text_bytes"`
	Text        string `json:"text"`
	Truncated   bool   `json:"text_truncated"`
	Authority   int64  `json:"authority_revision"`
}

func (m PeSITMessage) Key() string {
	return "pesit-msg-" + secure.Digest([]byte(m.RequesterID+"\x00"+m.ServerID+"\x00"+m.FileName+"\x00"+
		strconv.FormatInt(m.TransferID, 10)+"\x00"+m.Created+"\x00"+m.TextSHA256))
}

// SavePeSITMessage records a message with its event. The same message sent
// again (same key) is already recorded: it reports true and adds nothing.
func (t *Transaction) SavePeSITMessage(ctx context.Context, m *PeSITMessage) (bool, error) {
	if m.Authority != t.AuthorityRevision || t.Root != "/" {
		return false, ErrState
	}
	var exists bool
	if err := t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pesit_messages WHERE request_key=$1)`, m.Key()).Scan(&exists); err != nil || exists {
		return exists, err
	}
	evidence, err := json.Marshal(m)
	if err != nil {
		return false, err
	}
	event, err := t.Append(ctx, "PeSITMessageReceived", t.Actor, m)
	if err != nil {
		return false, err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO pesit_messages(tenant_id,partner_id,actor_id,request_key,evidence,event_id) VALUES($1,$2,$3,$4,$5,$6)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, m.Key(), evidence, event)
	return false, err
}

// PeSITMessagesFor lists recorded messages about one transfer: its
// number and file name (at most 32, oldest first).
func (t *Transaction) PeSITMessagesFor(ctx context.Context, transferID int64, fileName string) ([]PeSITMessage, error) {
	rows, err := t.Tx.Query(ctx, `SELECT m.evidence FROM pesit_messages m JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(m.tenant_id,m.partner_id,m.event_id)
		WHERE m.evidence->>'transfer_id'=$1 AND m.evidence->>'file_name'=$2 ORDER BY e.happened_at, m.request_key LIMIT 32`,
		strconv.FormatInt(transferID, 10), fileName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PeSITMessage
	for rows.Next() {
		var raw []byte
		var m PeSITMessage
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &m) != nil {
			return nil, ErrState
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
