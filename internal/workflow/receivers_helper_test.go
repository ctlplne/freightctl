package workflow

import (
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// receivers is one receiver of each kind that a connection can send to, with
// the directory that it needs. The digests of their secrets are all b's.
func receivers(address string) map[string]ConnectionRequest {
	pin, secret := strings.Repeat("a", 64), strings.Repeat("b", 64)
	const id = "4b0a8c55-0000-4000-8000-000000000001"
	return map[string]ConnectionRequest{
		"webdav": {Directory: "/inbox", Send: &delivery.Receiver{DAV: &delivery.DAVDefinition{StagingDirectory: "/private-stage",
			Destination:      secure.HTTPSReadDestination{Address: address, ServerName: "dav.partner.example", CAFile: "/k/ca.pem", CASHA256: pin, TokenFile: "/k/secret", TokenSHA256: secret},
			ReceiverContract: store.DAVReceiverContract{Schema: 1, DocumentSHA256: pin, StagingVisibility: "receiver-private", Put: "exclusive-create", Move: "source-etag-no-overwrite", Duplicates: "receiver-deduplicates-delivery-id", Receipt: "exact-readback"}}}},
		"nats-jetstream": {Send: &delivery.Receiver{JetStream: &delivery.JetStreamDefinition{Stream: "FILES", Subject: "files.acme",
			Destination:      delivery.JetStreamDestination{Address: address, ServerName: "nats.partner.example", CAFile: "/k/ca.pem", CASHA256: pin, User: "freightctl", PasswordFile: "/k/secret", PasswordSHA256: secret},
			ReceiverContract: store.JetStreamReceiverContract{Schema: 1, DocumentSHA256: pin, Acknowledgement: "jetstream-puback", Duplicates: "nats-msg-id-window", Receipt: "stream-last-by-subject"}}}},
		"s3": {Send: &delivery.Receiver{S3: &delivery.S3Definition{Prefix: "acme/invoices",
			Destination:      secure.S3Destination{Address: address, ServerName: "s3.partner.example", CAFile: "/k/ca.pem", CASHA256: pin, Region: "eu-central-1", Bucket: "partner-inbound", AccessKeyID: "AKIAEXAMPLE", SecretFile: "/k/secret", SecretSHA256: secret},
			ReceiverContract: store.S3ReceiverContract{Schema: 1, DocumentSHA256: pin, Visibility: "complete-multipart-upload", Overwrite: "if-none-match", Duplicates: "key-names-delivery-id", Receipt: "metadata-and-full-readback"}}}},
		"azure-blob": {Send: &delivery.Receiver{AzureBlob: &delivery.AzureBlobDefinition{Prefix: "acme/invoices",
			Destination:      secure.AzureBlobDestination{Address: address, ServerName: "partnerinbound.blob.core.windows.net", CAFile: "/k/ca.pem", CASHA256: pin, Account: "partnerinbound", Container: "acme-invoices", SASFile: "/k/secret", SASSHA256: secret},
			ReceiverContract: store.AzureBlobReceiverContract{Schema: 1, DocumentSHA256: pin, Visibility: "put-block-list", Overwrite: "if-none-match", Duplicates: "blob-names-delivery-id", Receipt: "metadata-and-full-readback"}}}},
		"gcs": {Send: &delivery.Receiver{GCS: &delivery.GCSDefinition{Prefix: "acme/invoices",
			Destination:      secure.GCSDestination{Address: address, ServerName: "storage.googleapis.com", CAFile: "/k/ca.pem", CASHA256: pin, Bucket: "acme-partner-inbound", ServiceAccount: "freightctl-sender@partner-project.iam.gserviceaccount.com", KeyFile: "/k/secret", KeySHA256: secret},
			ReceiverContract: store.GCSReceiverContract{Schema: 1, DocumentSHA256: pin, Visibility: "resumable-finalize", Overwrite: "if-generation-match-0", Duplicates: "object-names-delivery-id", Receipt: "generation-and-full-readback"}}}},
		"smb": {Send: &delivery.Receiver{SMB: &delivery.SMBDefinition{Folder: "acme/invoices",
			Destination:      secure.SMBDestination{Address: address, ServerName: "files.partner.example", Share: "inbound", User: "freightctl", Domain: "PARTNER", PasswordFile: "/k/secret", PasswordSHA256: secret},
			ReceiverContract: store.SMBReceiverContract{Schema: 1, DocumentSHA256: pin, Visibility: "hidden-partial-then-rename", Overwrite: "rename-no-replace", Duplicates: "file-names-delivery-id", Receipt: "full-readback"}}}},
		"msgraph-drive": {Send: &delivery.Receiver{GraphDrive: &delivery.GraphDriveDefinition{Folder: "Shared-Documents/inbound",
			Destination: secure.GraphDriveDestination{Address: address, ServerName: "graph.microsoft.com", TokenAddress: address, TokenServerName: "login.microsoftonline.com", ContentAddress: address, ContentServerName: "partner.sharepoint.com",
				CAFile: "/k/ca.pem", CASHA256: pin, Tenant: id, ClientID: id, CredentialFile: "/k/secret", CredentialSHA256: secret, DriveID: "b!drive"},
			ReceiverContract: store.GraphDriveReceiverContract{Schema: 1, DocumentSHA256: pin, Visibility: "deferred-commit-session", Overwrite: "conflict-fail", Duplicates: "item-names-delivery-id", Receipt: "quickxor-and-full-readback"}}}},
	}
}
