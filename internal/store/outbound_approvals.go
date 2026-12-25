package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

var ErrDispatchApproval = errors.New("current outbound dispatch approval required")

type OutboundDispatchPolicy struct {
	ApprovalPolicyBinding
	Author  string `json:"author_id,omitempty"`
	EventID string `json:"event_id,omitempty"`
}
type OutboundDispatchEffect struct {
	Protocol             string                    `json:"protocol"`
	Address              string                    `json:"address"`
	User                 string                    `json:"user"`
	Directory            string                    `json:"directory"`
	Filename             string                    `json:"filename"`
	FinalPath            string                    `json:"final_path"`
	HostFingerprint      string                    `json:"host_fingerprint"`
	KeyFingerprint       string                    `json:"key_fingerprint"`
	KeyReferenceHash     string                    `json:"key_reference_sha256"`
	Encryption           *EncryptionPolicy         `json:"encryption,omitempty"`
	RecipientFingerprint string                    `json:"recipient_fingerprint"`
	Workflow             *ExecutionBinding         `json:"workflow_binding,omitempty"`
	FTPS                 *OutboundFTPSEffect       `json:"ftps,omitempty"`
	DAV                  *OutboundDAVEffect        `json:"dav,omitempty"`
	AS2                  *OutboundAS2Effect        `json:"as2,omitempty"`
	JetStream            *OutboundJetStreamEffect  `json:"jetstream,omitempty"`
	AS1                  *OutboundAS1Effect        `json:"as1,omitempty"`
	AS3                  *OutboundAS3Effect        `json:"as3,omitempty"`
	S3                   *OutboundS3Effect         `json:"s3,omitempty"`
	AzureBlob            *OutboundAzureBlobEffect  `json:"azure_blob,omitempty"`
	GCS                  *OutboundGCSEffect        `json:"gcs,omitempty"`
	SMB                  *OutboundSMBEffect        `json:"smb,omitempty"`
	AS4                  *OutboundAS4Effect        `json:"as4,omitempty"`
	OFTP2                *OutboundOFTP2Effect      `json:"oftp2,omitempty"`
	PeSIT                *OutboundPeSITEffect      `json:"pesit,omitempty"`
	GraphDrive           *OutboundGraphDriveEffect `json:"graph_drive,omitempty"`
}

type AS2DispatchMessage struct {
	PreparedID         string                    `json:"prepared_id"`
	PreparationSHA256  string                    `json:"preparation_sha256"`
	MessageID          string                    `json:"message_id"`
	Date               string                    `json:"date"`
	SignedEntitySHA256 string                    `json:"signed_entity_sha256"`
	EnvelopeSHA256     string                    `json:"envelope_sha256"`
	EnvelopeSize       int64                     `json:"envelope_size_bytes"`
	EnvelopeProfile    secure.AS2EnvelopeProfile `json:"envelope_profile,omitempty"`
}

type OutboundAS2Effect struct {
	Profile              string               `json:"profile"`
	Message              AS2DispatchMessage   `json:"message"`
	From                 string               `json:"as2_from"`
	To                   string               `json:"as2_to"`
	ServerName           string               `json:"server_name"`
	CASHA256             string               `json:"ca_sha256"`
	CAReferenceHash      string               `json:"ca_reference_sha256"`
	SignerPin            string               `json:"signer_certificate_sha256"`
	RecipientPin         string               `json:"recipient_certificate_sha256"`
	ReceiptPin           string               `json:"receipt_signer_certificate_sha256"`
	ReceiptReferenceHash string               `json:"receipt_signer_reference_sha256"`
	ReceiptURL           string               `json:"receipt_delivery_option,omitempty"`
	ReceiverContract     *AS2ReceiverContract `json:"receiver_contract,omitempty"`
	ReceiptRollover      *AS2ReceiptRollover  `json:"receipt_signer_rollover,omitempty"`
}

type AS2ReceiptRollover struct {
	SuccessorPin           string `json:"successor_certificate_sha256"`
	SuccessorReferenceHash string `json:"successor_reference_sha256"`
	AcceptFrom             string `json:"accept_from"`
	PreviousVerifyUntil    string `json:"previous_verify_until"`
}

// AS2ReceiverContract identifies the reviewed promise to deduplicate an
// exact request and return its committed synchronous MDN until a cutoff.
type AS2ReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Duplicates     string `json:"duplicates"`
	ReplayUntil    string `json:"replay_until"`
}

// FTPSReceiverContract records an explicitly approved receiver promise. The
// digest identifies the operator's contract document; it is not proof that a
// receiver enforces the promise. FTP itself cannot enforce consumer visibility
// or deduplication and its rename can replace an existing name.
type FTPSReceiverContract struct {
	Schema            int    `json:"schema_version"`
	DocumentSHA256    string `json:"document_sha256"`
	StagingVisibility string `json:"staging_visibility"`
	Rename            string `json:"rename"`
	Duplicates        string `json:"duplicates"`
	Receipt           string `json:"receipt"`
}

type OutboundFTPSEffect struct {
	Mode                  string               `json:"mode"`
	ServerName            string               `json:"server_name"`
	CASHA256              string               `json:"ca_sha256"`
	CAReferenceHash       string               `json:"ca_reference_sha256"`
	PasswordReferenceHash string               `json:"password_reference_sha256"`
	StagingPath           string               `json:"staging_path"`
	ReceiverContract      FTPSReceiverContract `json:"receiver_contract"`
}

// A receiver contract identifies an explicit operator promise,not proof that
// the server hides stage bytes or deduplicates downstream business effects.
type DAVReceiverContract struct {
	Schema            int    `json:"schema_version"`
	DocumentSHA256    string `json:"document_sha256"`
	StagingVisibility string `json:"staging_visibility"`
	Put               string `json:"put"`
	Move              string `json:"move"`
	Duplicates        string `json:"duplicates"`
	Receipt           string `json:"receipt"`
}

type OutboundDAVEffect struct {
	Profile               string              `json:"profile"`
	Authentication        string              `json:"authentication"`
	ServerName            string              `json:"server_name"`
	CASHA256              string              `json:"ca_sha256"`
	CAReferenceHash       string              `json:"ca_reference_sha256"`
	TokenReferenceHash    string              `json:"token_reference_sha256,omitempty"`
	PasswordReferenceHash string              `json:"password_reference_sha256,omitempty"`
	StagingPath           string              `json:"staging_path"`
	ReceiverContract      DAVReceiverContract `json:"receiver_contract"`
}

// JetStreamReceiverContract is the receiver operator's documented promise:
// a stream acknowledgement means stored, Nats-Msg-Id duplicates are
// recognized inside the stream's window, and the last message on the exact
// subject can be read back.
type JetStreamReceiverContract struct {
	Schema          int    `json:"schema_version"`
	DocumentSHA256  string `json:"document_sha256"`
	Acknowledgement string `json:"acknowledgement"`
	Duplicates      string `json:"duplicates"`
	Receipt         string `json:"receipt"`
}

type OutboundJetStreamEffect struct {
	Profile               string                    `json:"profile"`
	ServerName            string                    `json:"server_name"`
	CASHA256              string                    `json:"ca_sha256"`
	CAReferenceHash       string                    `json:"ca_reference_sha256"`
	PasswordReferenceHash string                    `json:"password_reference_sha256"`
	Stream                string                    `json:"stream"`
	ReceiverContract      JetStreamReceiverContract `json:"receiver_contract"`
}

// AS1ReceiverContract is the partner's documented promise: their mail
// server's 250 means queued for their AS1 system, and they answer with a
// signed SHA-256 MDN mailed back to our receipt address.
type AS1ReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Acceptance     string `json:"acceptance"`
	Receipt        string `json:"receipt"`
}

// OutboundAS1Effect is what a reviewer approves for an AS1 send: who signs,
// who can decrypt, whose receipt counts, where it goes and where the receipt
// is filed. Reference paths appear only as hashes.
type OutboundAS1Effect struct {
	Profile            string              `json:"profile"`
	ServerName         string              `json:"server_name"`
	CASHA256           string              `json:"ca_sha256"`
	CAReferenceHash    string              `json:"ca_reference_sha256"`
	From               string              `json:"from"`
	To                 string              `json:"to"`
	MessageID          string              `json:"message_id"`
	SignerPin          string              `json:"signer_certificate_sha256"`
	RecipientPin       string              `json:"recipient_certificate_sha256"`
	ReceiptPin         string              `json:"receipt_signer_certificate_sha256"`
	EnvelopeProfile    string              `json:"envelope_profile"`
	SignedEntitySHA256 string              `json:"signed_entity_sha256"`
	ReceiptDirectory   string              `json:"receipt_directory"`
	ReceiverContract   AS1ReceiverContract `json:"receiver_contract"`
}

// AS3ReceiverContract is the partner's documented promise: their FTPS
// server's 226 means the message is stored for their AS3 system, and they
// leave a signed SHA-256 MDN in the agreed folder for us to collect.
type AS3ReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Acceptance     string `json:"acceptance"`
	Receipt        string `json:"receipt"`
}

// OutboundAS3Effect is what a reviewer approves for an AS3 send: the
// partner's FTPS server and account, who signs, who can decrypt, whose
// receipt counts and where it is collected. Reference paths appear only as
// hashes.
// S3ReceiverContract is the receiver operator's documented promise: an
// object becomes visible only when its multipart upload completes,
// completion is refused if the key exists, the key names one delivery, and
// the stored object's metadata and full bytes can be read back.
type S3ReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Visibility     string `json:"visibility"`
	Overwrite      string `json:"overwrite"`
	Duplicates     string `json:"duplicates"`
	Receipt        string `json:"receipt"`
}

// OutboundS3Effect is what a reviewer approves for an S3 send: the
// service, its pinned trust, the bucket and the granted prefix. The secret
// key reference appears only as a hash; the access key ID is the effect's
// user.
type OutboundS3Effect struct {
	Profile             string             `json:"profile"`
	ServerName          string             `json:"server_name"`
	CASHA256            string             `json:"ca_sha256"`
	CAReferenceHash     string             `json:"ca_reference_sha256"`
	SecretReferenceHash string             `json:"secret_key_reference_sha256"`
	Region              string             `json:"region"`
	Bucket              string             `json:"bucket"`
	Prefix              string             `json:"prefix"`
	ReceiverContract    S3ReceiverContract `json:"receiver_contract"`
}

// AzureBlobReceiverContract is the receiver operator's documented promise: a
// blob becomes visible only when its block list is committed, the commit is
// refused if the name exists, the name belongs to one delivery, and the
// committed blob's metadata and full bytes can be read back.
type AzureBlobReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Visibility     string `json:"visibility"`
	Overwrite      string `json:"overwrite"`
	Duplicates     string `json:"duplicates"`
	Receipt        string `json:"receipt"`
}

// OutboundAzureBlobEffect is what a reviewer approves for an Azure Blob
// send: the account, its pinned trust, the container and the granted
// prefix. The SAS reference appears only as a hash; the account is the
// effect's user.
type OutboundAzureBlobEffect struct {
	Profile          string                    `json:"profile"`
	ServerName       string                    `json:"server_name"`
	CASHA256         string                    `json:"ca_sha256"`
	CAReferenceHash  string                    `json:"ca_reference_sha256"`
	SASReferenceHash string                    `json:"sas_reference_sha256"`
	Account          string                    `json:"account"`
	Container        string                    `json:"container"`
	Prefix           string                    `json:"prefix"`
	ReceiverContract AzureBlobReceiverContract `json:"receiver_contract"`
}

// GraphDriveReceiverContract is the receiver operator's documented promise
// for a OneDrive or SharePoint drive: a file uploaded into a deferred-commit
// session becomes visible only on the commit, which is refused if the name
// exists; the name belongs to one delivery; the committed file's
// QuickXorHash and full bytes can be read back.
type GraphDriveReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Visibility     string `json:"visibility"`
	Overwrite      string `json:"overwrite"`
	Duplicates     string `json:"duplicates"`
	Receipt        string `json:"receipt"`
}

// OutboundGraphDriveEffect is what a reviewer approves for a OneDrive or
// SharePoint send: the three pinned Microsoft services, the tenant, the
// registered application, the exact certificate credential it signs with,
// the drive and the granted folder. References appear only as hashes; the
// application's client ID is the effect's user.
type OutboundGraphDriveEffect struct {
	Profile                 string                     `json:"profile"`
	ServerName              string                     `json:"server_name"`
	TokenAddress            string                     `json:"token_address"`
	TokenServerName         string                     `json:"token_server_name"`
	ContentAddress          string                     `json:"content_address"`
	ContentServerName       string                     `json:"content_server_name"`
	CASHA256                string                     `json:"ca_sha256"`
	CAReferenceHash         string                     `json:"ca_reference_sha256"`
	CredentialReferenceHash string                     `json:"credential_reference_sha256"`
	CredentialSHA256        string                     `json:"credential_sha256"`
	Tenant                  string                     `json:"tenant_id"`
	ClientID                string                     `json:"client_id"`
	DriveID                 string                     `json:"drive_id"`
	Folder                  string                     `json:"folder"`
	ReceiverContract        GraphDriveReceiverContract `json:"receiver_contract"`
}

// GCSReceiverContract is the receiver operator's documented promise: an
// object becomes visible only when its resumable upload finalizes, the
// finalization is refused if a live object has the name, the name belongs
// to one delivery, and the object's generation and full bytes can be read
// back.
type GCSReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Visibility     string `json:"visibility"`
	Overwrite      string `json:"overwrite"`
	Duplicates     string `json:"duplicates"`
	Receipt        string `json:"receipt"`
}

// OutboundGCSEffect is what a reviewer approves for a Cloud Storage send:
// the service, its pinned trust, the bucket, the granted prefix and the
// service account. The key reference appears only as a hash; the account is
// the effect's user.
type OutboundGCSEffect struct {
	Profile          string              `json:"profile"`
	ServerName       string              `json:"server_name"`
	CASHA256         string              `json:"ca_sha256"`
	CAReferenceHash  string              `json:"ca_reference_sha256"`
	KeyReferenceHash string              `json:"key_reference_sha256"`
	ServiceAccount   string              `json:"service_account"`
	Bucket           string              `json:"bucket"`
	Prefix           string              `json:"prefix"`
	ReceiverContract GCSReceiverContract `json:"receiver_contract"`
}

// AS4ReceiverContract is the receiver operator's documented promise: a
// signed non-repudiation receipt in the HTTP response, duplicate
// elimination by message id (so an identical resend is safe and answered
// with a receipt again), and the attachment stored as its exact octets.
type AS4ReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Receipt        string `json:"receipt"`
	Duplicates     string `json:"duplicates"`
	Payload        string `json:"payload"`
	// EncryptedTo, when present, is the SHA-256 of the partner certificate
	// the payload is encrypted to (eDelivery AS4: AES-128-GCM under
	// RSA-OAEP); the receiver decrypts with its key.
	EncryptedTo string `json:"encrypted_to_certificate_sha256,omitempty"`
}

// OFTP2ReceiverContract is the partner operator's documented promise: a
// signed end-to-end response (EERP) for every virtual file it receives,
// duplicate detection by virtual file identity (dataset name, date and time
// stamp, originator, destination), so an identical resend is refused as a
// duplicate and never delivered twice, and the file kept as its exact
// octets.
type OFTP2ReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Response       string `json:"response"`
	Duplicates     string `json:"duplicates"`
	Payload        string `json:"payload"`
	// SignedBy, when present, is the SHA-256 of the certificate freightctl
	// signs each file with (CMS SignedData); the receiver verifies it.
	SignedBy string `json:"signed_by_certificate_sha256,omitempty"`
	// EncryptedTo, when present, is the SHA-256 of the partner certificate
	// each file is encrypted to (CMS EnvelopedData, RFC 5024 §6.3); the
	// receiver decrypts it with that certificate's key.
	EncryptedTo string `json:"encrypted_to_certificate_sha256,omitempty"`
	// AuthenticatedBy, when present, is the SHA-256 of the certificate
	// this station proves it holds in OFTP2 secure authentication
	// (SSIDAUTH Y); the partner is challenged with its EERP certificate.
	AuthenticatedBy string `json:"authenticated_by_certificate_sha256,omitempty"`
	// RecordFormat, when present, sends the file as text (T) or as records
	// (F fixed of RecordLength octets, stored back to back; V variable of
	// at most RecordLength octets, stored each behind a 2-octet length),
	// which the receiver keeps as records. Absent means unstructured (U).
	RecordFormat string `json:"record_format,omitempty"`
	RecordLength int64  `json:"record_length,omitempty"`
	// RoutedDestination, when present, is the final station the partner
	// routes the file to as a clearing centre (SFIDDEST); that station's
	// signed EERP comes back through the partner.
	RoutedDestination string `json:"routed_destination_code,omitempty"`
}

// OutboundOFTP2Effect is what a reviewer approves for an OFTP2 send: the
// partner station's TLS name and CA pin, both OFTP codes, the virtual
// file's exact identity, the suite and the partner's pinned EERP
// certificate. The password reference appears only as a hash.
type OutboundOFTP2Effect struct {
	Profile           string                `json:"profile"`
	ServerName        string                `json:"server_name"`
	CASHA256          string                `json:"ca_sha256"`
	StationCode       string                `json:"station_code"`
	PartnerCode       string                `json:"partner_code"`
	PasswordReference string                `json:"station_password_reference_sha256"`
	Dataset           string                `json:"dataset"`
	Date              string                `json:"date"`
	Time              string                `json:"time"`
	Description       string                `json:"description"`
	CipherSuite       int                   `json:"cipher_suite"`
	EERPPin           string                `json:"eerp_certificate_sha256"`
	ReceiverContract  OFTP2ReceiverContract `json:"receiver_contract"`
}

// PeSITReceiverContract is what the partner's PeSIT server promises,
// reviewed before anything is sent: its acknowledgement of the end of
// transfer with diagnostic 0 confirms it holds exactly the bytes and
// records announced; a resend of the same transfer under the same name
// leaves one copy of the same bytes; binary data is kept as exact octets.
type PeSITReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Confirmation   string `json:"confirmation"`
	Duplicates     string `json:"duplicates"`
	Payload        string `json:"payload"`
}

// OutboundPeSITEffect is what a reviewer approves for a PeSIT send: the
// partner's server and its pinned TLS CA, both PeSIT identities, the file
// name, type, record length and the transfer's fixed number and stamp. The
// password reference appears only as its SHA-256.
type OutboundPeSITEffect struct {
	Profile           string                `json:"profile"`
	ServerName        string                `json:"server_name"`
	CASHA256          string                `json:"ca_sha256"`
	RequesterID       string                `json:"requester_id"`
	ServerID          string                `json:"server_id"`
	PasswordReference string                `json:"password_reference_sha256"`
	FileName          string                `json:"file_name"`
	FileType          int                   `json:"file_type"`
	RecordLength      int                   `json:"record_length"`
	TransferID        int                   `json:"transfer_id"`
	Created           string                `json:"created"`
	ReceiverContract  PeSITReceiverContract `json:"receiver_contract"`
}

// OutboundAS4Effect is what a reviewer approves for an AS4 send: the
// endpoint and its pinned TLS CA, both parties, the business collaboration
// and the two pinned certificates. Key references never appear.
type OutboundAS4Effect struct {
	Profile          string              `json:"profile"`
	ServerName       string              `json:"server_name"`
	Path             string              `json:"path"`
	CASHA256         string              `json:"ca_sha256"`
	From             string              `json:"from_party_id"`
	FromRole         string              `json:"from_role"`
	To               string              `json:"to_party_id"`
	ToRole           string              `json:"to_role"`
	Agreement        string              `json:"agreement"`
	Service          string              `json:"service"`
	ServiceType      string              `json:"service_type"`
	Action           string              `json:"action"`
	PayloadMIME      string              `json:"payload_mime_type"`
	SignerPin        string              `json:"signer_certificate_sha256"`
	ReceiverPin      string              `json:"receiver_certificate_sha256"`
	ReceiverContract AS4ReceiverContract `json:"receiver_contract"`
	// A pull offer names its channel and the pinned puller certificate.
	MPC       string `json:"mpc,omitempty"`
	PullerPin string `json:"puller_certificate_sha256,omitempty"`
}

// SMBReceiverContract is the receiver operator's documented promise: a
// delivery is written under a hidden partial name that consumers ignore,
// becomes visible only by a rename that never replaces an existing file,
// owns exactly its delivery-id file name, and can be read back in full.
type SMBReceiverContract struct {
	Schema         int    `json:"schema_version"`
	DocumentSHA256 string `json:"document_sha256"`
	Visibility     string `json:"visibility"`
	Overwrite      string `json:"overwrite"`
	Duplicates     string `json:"duplicates"`
	Receipt        string `json:"receipt"`
}

// OutboundSMBEffect is what a reviewer approves for an SMB send: the
// server, share, account and the granted folder. The password reference
// appears only as a hash; the account is the effect's user.
type OutboundSMBEffect struct {
	Profile               string              `json:"profile"`
	ServerName            string              `json:"server_name"`
	Share                 string              `json:"share"`
	Domain                string              `json:"domain"`
	PasswordReferenceHash string              `json:"password_reference_sha256"`
	Folder                string              `json:"folder"`
	ReceiverContract      SMBReceiverContract `json:"receiver_contract"`
}

type OutboundAS3Effect struct {
	Profile               string              `json:"profile"`
	Mode                  string              `json:"mode"`
	ServerName            string              `json:"server_name"`
	CASHA256              string              `json:"ca_sha256"`
	CAReferenceHash       string              `json:"ca_reference_sha256"`
	PasswordReferenceHash string              `json:"password_reference_sha256"`
	From                  string              `json:"from"`
	To                    string              `json:"to"`
	MessageID             string              `json:"message_id"`
	PartnerRoute          string              `json:"partner_route"`
	ReceiptPath           string              `json:"receipt_path"`
	SignerPin             string              `json:"signer_certificate_sha256"`
	RecipientPin          string              `json:"recipient_certificate_sha256"`
	ReceiptPin            string              `json:"receipt_signer_certificate_sha256"`
	EnvelopeProfile       string              `json:"envelope_profile"`
	SignedEntitySHA256    string              `json:"signed_entity_sha256"`
	ReceiverContract      AS3ReceiverContract `json:"receiver_contract"`
}

type OutboundDispatchDefinition struct {
	Schema            int                    `json:"schema_version"`
	Author            string                 `json:"author_id"`
	Authority         int64                  `json:"authority_revision"`
	Reviewer          string                 `json:"reviewer_id"`
	ReviewerAuthority int64                  `json:"reviewer_authority_revision"`
	Policy            ApprovalPolicyBinding  `json:"policy"`
	DeliveryID        string                 `json:"delivery_id"`
	DeliveryRevision  int64                  `json:"delivery_revision"`
	DeliveryHash      string                 `json:"delivery_hash"`
	Source            File                   `json:"source"`
	StorageID         string                 `json:"storage_id"`
	Root              string                 `json:"namespace_root"`
	Effect            OutboundDispatchEffect `json:"effect"`
	AttemptLimit      int                    `json:"attempt_limit"`
}
type OutboundDispatchSummary struct {
	ID         string    `json:"id"`
	Author     string    `json:"author_id"`
	Reviewer   string    `json:"reviewer_id"`
	DeliveryID string    `json:"delivery_id"`
	Hash       string    `json:"definition_hash"`
	State      string    `json:"state"`
	Revision   int64     `json:"revision"`
	CreatedAt  time.Time `json:"created_at"`
	EventID    string    `json:"changed_event_id"`
}
type OutboundDispatchReview struct {
	OutboundDispatchSummary
	Definition OutboundDispatchDefinition `json:"definition"`
}
type OutboundDispatchPage struct {
	Reviews []OutboundDispatchSummary `json:"reviews"`
	Next    string                    `json:"next,omitempty"`
}

func (t *Transaction) OutboundDispatchPolicy(ctx context.Context) (*OutboundDispatchPolicy, error) {
	if _, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":outbound-dispatch-policy"); err != nil {
		return nil, err
	}
	p := &OutboundDispatchPolicy{ApprovalPolicyBinding: ApprovalPolicyBinding{Mode: "author"}}
	err := t.Tx.QueryRow(ctx, `SELECT revision,mode,actor_id::text,event_id::text FROM outbound_dispatch_policies WHERE tenant_id=$1 AND partner_id=$2 ORDER BY revision DESC LIMIT 1`, t.Scope.Tenant, t.Scope.Partner).Scan(&p.Revision, &p.Mode, &p.Author, &p.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	return p, err
}
func (t *Transaction) SaveOutboundDispatchPolicy(ctx context.Context, p *OutboundDispatchPolicy) error {
	e, err := t.Append(ctx, "OutboundDispatchPolicyChanged", t.Scope.Partner, p)
	if err != nil {
		return err
	}
	p.EventID = e
	_, err = t.Tx.Exec(ctx, `INSERT INTO outbound_dispatch_policies VALUES($1,$2,$3,$4,$5,$6)`, t.Scope.Tenant, t.Scope.Partner, p.Revision, p.Mode, t.Actor, e)
	return err
}
func (t *Transaction) OutboundDispatchReviewer(ctx context.Context, id string) (int64, error) {
	var rev int64
	err := t.Tx.QueryRow(ctx, `SELECT authority_revision FROM credentials WHERE tenant_id=$1 AND partner_id=$2 AND actor_id=$3 AND namespace_root='/' AND permissions @> ARRAY['inspect','workflow_approve']::text[] AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())`, t.Scope.Tenant, t.Scope.Partner, id).Scan(&rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return rev, err
}
func (t *Transaction) CheckOutboundDispatch(ctx context.Context, id string) error {
	var current bool
	err := t.Tx.QueryRow(ctx, `SELECT freightctl_outbound_dispatch_current($1,$2,$3,$4)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, id).Scan(&current)
	if err == nil && !current {
		return ErrDispatchApproval
	}
	return err
}

// DispatchAttempts is how often a delivery may be tried in all under the
// consent of its reviewer, counted by its fence, or 0 if it needs none.
func (t *Transaction) DispatchAttempts(ctx context.Context, id string) (int, error) {
	var n int
	err := t.Tx.QueryRow(ctx, `SELECT coalesce(freightctl_outbound_dispatch_attempts($1,$2,$3,$4),0)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, id).Scan(&n)
	return n, err
}
func (t *Transaction) OutboundDispatchReview(ctx context.Context, id string, lock bool) (*OutboundDispatchReview, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	q := `SELECT review_id::text,actor_id::text,reviewer_id::text,delivery_id::text,definition_hash,state,revision,created_at,changed_event_id::text,definition FROM outbound_dispatch_reviews WHERE tenant_id=$1 AND partner_id=$2 AND review_id=$3 AND (actor_id=$4 OR reviewer_id=$4)`
	if lock {
		q += ` FOR UPDATE`
	}
	var r OutboundDispatchReview
	var data []byte
	err := t.Tx.QueryRow(ctx, q, t.Scope.Tenant, t.Scope.Partner, id, t.Actor).Scan(&r.ID, &r.Author, &r.Reviewer, &r.DeliveryID, &r.Hash, &r.State, &r.Revision, &r.CreatedAt, &r.EventID, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(data, &r.Definition) != nil {
		return nil, ErrIsolation
	}
	b, err := json.Marshal(r.Definition)
	if err != nil || secure.Digest(b) != r.Hash || r.Definition.Author != r.Author || r.Definition.Reviewer != r.Reviewer || r.Definition.DeliveryID != r.DeliveryID || !validOutboundDispatchProtocol(r.Definition.Schema, r.Definition.Effect) {
		return nil, ErrIsolation
	}
	r.CreatedAt = r.CreatedAt.UTC()
	return &r, nil
}

func validOutboundDispatchProtocol(schema int, effect OutboundDispatchEffect) bool {
	if schema == 15 {
		return effect.Protocol == "msgraph-drive" && effect.GraphDrive != nil && effect.PeSIT == nil && effect.OFTP2 == nil && effect.AS4 == nil && effect.SMB == nil && effect.GCS == nil && effect.AzureBlob == nil && effect.S3 == nil && effect.AS3 == nil && effect.AS1 == nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && (effect.Workflow == nil || effect.Workflow.Exact())
	}
	if effect.GraphDrive != nil {
		return false
	}
	if schema == 14 {
		return effect.Protocol == "pesit" && effect.PeSIT != nil && effect.OFTP2 == nil && effect.AS4 == nil && effect.SMB == nil && effect.GCS == nil && effect.AzureBlob == nil && effect.S3 == nil && effect.AS3 == nil && effect.AS1 == nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && effect.Workflow == nil
	}
	if effect.PeSIT != nil {
		return false
	}
	if schema == 13 {
		return effect.Protocol == "oftp2" && effect.OFTP2 != nil && effect.AS4 == nil && effect.SMB == nil && effect.GCS == nil && effect.AzureBlob == nil && effect.S3 == nil && effect.AS3 == nil && effect.AS1 == nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && effect.Workflow == nil
	}
	if effect.OFTP2 != nil {
		return false
	}
	if schema == 12 {
		return effect.Protocol == "as4" && effect.AS4 != nil && effect.SMB == nil && effect.GCS == nil && effect.AzureBlob == nil && effect.S3 == nil && effect.AS3 == nil && effect.AS1 == nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && effect.Workflow == nil
	}
	if effect.AS4 != nil {
		return false
	}
	if schema == 11 {
		return effect.Protocol == "smb" && effect.SMB != nil && effect.GCS == nil && effect.AzureBlob == nil && effect.S3 == nil && effect.AS3 == nil && effect.AS1 == nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && (effect.Workflow == nil || effect.Workflow.Exact())
	}
	if effect.SMB != nil {
		return false
	}
	if schema == 10 {
		return effect.Protocol == "gcs" && effect.GCS != nil && effect.AzureBlob == nil && effect.S3 == nil && effect.AS3 == nil && effect.AS1 == nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && (effect.Workflow == nil || effect.Workflow.Exact())
	}
	if effect.GCS != nil {
		return false
	}
	if schema == 9 {
		return effect.Protocol == "azure-blob" && effect.AzureBlob != nil && effect.S3 == nil && effect.AS3 == nil && effect.AS1 == nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && (effect.Workflow == nil || effect.Workflow.Exact())
	}
	if effect.AzureBlob != nil {
		return false
	}
	if schema == 8 {
		return effect.Protocol == "s3" && effect.S3 != nil && effect.AS3 == nil && effect.AS1 == nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && (effect.Workflow == nil || effect.Workflow.Exact())
	}
	if effect.S3 != nil {
		return false
	}
	if schema == 7 {
		return effect.Protocol == "as3-ftps" && effect.AS3 != nil && effect.AS1 == nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && effect.Workflow == nil
	}
	if effect.AS3 != nil {
		return false
	}
	if schema == 6 {
		return effect.Protocol == "as1-smtps" && effect.AS1 != nil && effect.JetStream == nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && effect.Workflow == nil
	}
	if effect.AS1 != nil {
		return false
	}
	if schema == 5 {
		return effect.Protocol == "nats-jetstream" && effect.JetStream != nil && effect.AS2 == nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && (effect.Workflow == nil || effect.Workflow.Exact())
	}
	if effect.JetStream != nil {
		return false
	}
	if schema == 4 {
		return effect.Protocol == "as2" && effect.AS2 != nil && effect.DAV == nil && effect.FTPS == nil && effect.Encryption == nil && effect.Workflow == nil
	}
	if effect.AS2 != nil {
		return false
	}
	if schema == 3 {
		return effect.Protocol == "webdav" && effect.DAV != nil && effect.FTPS == nil && effect.Encryption == nil && (effect.Workflow == nil || effect.Workflow.Exact())
	}
	if schema == 1 {
		return effect.Protocol == "sftp" && effect.FTPS == nil && effect.DAV == nil
	}
	return schema == 2 && effect.Protocol == "ftps" && effect.FTPS != nil && effect.DAV == nil
}
func (t *Transaction) SaveOutboundDispatchReview(ctx context.Context, r *OutboundDispatchReview, previous int64) error {
	e, err := t.Append(ctx, "OutboundDispatchReviewChanged", r.ID, r)
	if err != nil {
		return err
	}
	r.EventID = e
	if previous == 0 {
		d, err := json.Marshal(r.Definition)
		if err != nil {
			return err
		}
		_, err = t.Tx.Exec(ctx, `INSERT INTO outbound_dispatch_reviews VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, t.Scope.Tenant, t.Scope.Partner, r.Author, r.ID, r.Reviewer, r.DeliveryID, d, r.Hash, r.State, r.Revision, r.CreatedAt, e, r.Definition.Policy.Revision)
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE outbound_dispatch_reviews SET state=$1,revision=$2,changed_event_id=$3 WHERE tenant_id=$4 AND partner_id=$5 AND review_id=$6 AND revision=$7`, r.State, r.Revision, e, t.Scope.Tenant, t.Scope.Partner, r.ID, previous)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrRevision
	}
	return err
}
func (t *Transaction) OutboundDispatchReviews(ctx context.Context, after string, limit int) (*OutboundDispatchPage, error) {
	if (after != "" && !ValidID(after)) || limit < 1 || limit > 100 {
		return nil, ErrLimit
	}
	rows, err := t.Tx.Query(ctx, `SELECT review_id::text,actor_id::text,reviewer_id::text,delivery_id::text,definition_hash,state,revision,created_at,changed_event_id::text FROM outbound_dispatch_reviews WHERE tenant_id=$1 AND partner_id=$2 AND (actor_id=$3 OR reviewer_id=$3) AND ($4='' OR review_id>nullif($4,'')::uuid) ORDER BY review_id LIMIT $5`, t.Scope.Tenant, t.Scope.Partner, t.Actor, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := &OutboundDispatchPage{Reviews: []OutboundDispatchSummary{}}
	for rows.Next() {
		var r OutboundDispatchSummary
		if err = rows.Scan(&r.ID, &r.Author, &r.Reviewer, &r.DeliveryID, &r.Hash, &r.State, &r.Revision, &r.CreatedAt, &r.EventID); err != nil {
			return nil, err
		}
		r.CreatedAt = r.CreatedAt.UTC()
		page.Reviews = append(page.Reviews, r)
	}
	if len(page.Reviews) > limit {
		page.Next = page.Reviews[limit-1].ID
		page.Reviews = page.Reviews[:limit]
	}
	return page, rows.Err()
}
