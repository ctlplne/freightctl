package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"reflect"
	"regexp"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/ftpsclient"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// FTPSDefinition is a distinct schema2 delivery profile. It deliberately cannot
// inherit SFTP's exclusive hardlink or fsync guarantees. Registered workflows
// retain their exact execution binding and optional approved recipient policy.
type FTPSDefinition struct {
	Destination      secure.FTPSDestination     `json:"destination"`
	StagingDirectory string                     `json:"staging_directory"`
	ReceiverContract store.FTPSReceiverContract `json:"receiver_contract"`
}

func ValidFTPSFilename(name string) bool {
	// The immutable final name has a UUID prefix, but a trailing dot still
	// violates the same virtual-path rule used by the wire adapter. Refuse it
	// before admitting a draft instead of stranding bytes after STOR.
	return namePattern.MatchString(name) && !strings.HasSuffix(name, ".")
}

// Valid checks only the immutable configuration. It opens no file or socket;
// the worker must still check the live references and execution authority.
func (f *FTPSDefinition) Valid(directory string) bool { return validFTPSDefinition(f, directory) }

var ftpsStepPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func validFTPSBinding(b *store.ExecutionBinding) bool {
	return b == nil || (store.ValidID(b.WorkflowID) && b.WorkflowVersion > 0 && dispatchHashPattern.MatchString(b.WorkflowHash) && store.ValidID(b.RunID) && ftpsStepPattern.MatchString(b.StepID) && store.ValidID(b.ConnectionID) && b.ConnectionVersion > 0 && dispatchHashPattern.MatchString(b.ConnectionHash))
}

func validFTPSDefinition(f *FTPSDefinition, finalDirectory string) bool {
	if f == nil || secure.ValidateFTPSDestination(f.Destination) != nil {
		return false
	}
	for _, name := range []string{f.StagingDirectory, finalDirectory} {
		canonical, err := vpath.Canonical(name)
		if err != nil || canonical != name || len(name) > 768 || vpath.ControlPath(name) {
			return false
		}
	}
	// Separate approved trees prevent a staging path from being mistaken for a
	// final path. The receiver contract must also hide the stage from consumers.
	if vpath.Within(f.StagingDirectory, finalDirectory) || vpath.Within(finalDirectory, f.StagingDirectory) {
		return false
	}
	c := f.ReceiverContract
	return c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.StagingVisibility == "receiver-private" && c.Rename == "may-replace" && c.Duplicates == "receiver-deduplicates-delivery-id" && c.Receipt == "exact-readback"
}

func validProtocolDefinition(d *Definition) bool {
	if d.Schema == 15 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.AS1 == nil && d.AS3 == nil && d.S3 == nil && d.AzureBlob == nil && d.GCS == nil && d.SMB == nil && d.AS4 == nil && d.OFTP2 == nil && d.PeSIT == nil && (d.Binding == nil || d.Binding.Exact()) && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.GraphDrive.Valid()
	}
	if d.GraphDrive != nil {
		return false
	}
	if d.Schema == 14 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.AS1 == nil && d.AS3 == nil && d.S3 == nil && d.AzureBlob == nil && d.GCS == nil && d.SMB == nil && d.AS4 == nil && d.OFTP2 == nil && d.Binding == nil && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.PeSIT.Valid(d.Source)
	}
	if d.PeSIT != nil {
		return false
	}
	if d.Schema == 13 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.AS1 == nil && d.AS3 == nil && d.S3 == nil && d.AzureBlob == nil && d.GCS == nil && d.SMB == nil && d.AS4 == nil && d.Binding == nil && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.OFTP2.Valid(d.Source)
	}
	if d.OFTP2 != nil {
		return false
	}
	if d.Schema == 12 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.AS1 == nil && d.AS3 == nil && d.S3 == nil && d.AzureBlob == nil && d.GCS == nil && d.SMB == nil && d.Binding == nil && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.AS4.Valid(d.Source)
	}
	if d.AS4 != nil {
		return false
	}
	if d.Schema == 11 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.AS1 == nil && d.AS3 == nil && d.S3 == nil && d.AzureBlob == nil && d.GCS == nil && (d.Binding == nil || d.Binding.Exact()) && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && secure.ValidSMBName(d.Filename) && ValidFTPSFilename(d.Filename) && d.SMB.Valid()
	}
	if d.SMB != nil {
		return false
	}
	if d.Schema == 10 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.AS1 == nil && d.AS3 == nil && d.S3 == nil && d.AzureBlob == nil && (d.Binding == nil || d.Binding.Exact()) && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.GCS.Valid()
	}
	if d.GCS != nil {
		return false
	}
	if d.Schema == 9 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.AS1 == nil && d.AS3 == nil && d.S3 == nil && (d.Binding == nil || d.Binding.Exact()) && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.AzureBlob.Valid()
	}
	if d.AzureBlob != nil {
		return false
	}
	if d.Schema == 8 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.AS1 == nil && d.AS3 == nil && (d.Binding == nil || d.Binding.Exact()) && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.S3.Valid()
	}
	if d.S3 != nil {
		return false
	}
	if d.Schema == 7 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.AS1 == nil && d.Binding == nil && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.AS3.Valid()
	}
	if d.AS3 != nil {
		return false
	}
	if d.Schema == 6 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && d.JetStream == nil && d.Binding == nil && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.AS1.Valid()
	}
	if d.AS1 != nil {
		return false
	}
	if d.Schema == 5 {
		return d.FTPS == nil && d.DAV == nil && d.AS2 == nil && (d.Binding == nil || d.Binding.Exact()) && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && ValidFTPSFilename(d.Filename) && d.JetStream.Valid()
	}
	if d.JetStream != nil {
		return false
	}
	if d.Schema == 4 {
		return d.FTPS == nil && d.DAV == nil && d.Binding == nil && d.Encryption == nil && d.Transfer == nil &&
			reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && d.Directory == "" && d.Filename == "" && d.AS2.valid()
	}
	if d.AS2 != nil {
		return false
	}
	if d.Schema == 3 {
		return d.FTPS == nil && d.Encryption == nil && (d.Binding == nil || d.Binding.Exact()) && d.Transfer == nil && reflect.DeepEqual(d.Destination, secure.SSHDestination{}) && ValidFTPSFilename(d.Filename) && d.DAV.Valid(d.Directory)
	}
	if d.DAV != nil {
		return false
	}
	if d.Schema == 1 {
		return d.FTPS == nil
	}
	ssh := d.Destination
	encryption := d.Encryption
	validEncryption := encryption == nil || (d.Binding != nil && store.ValidID(encryption.Key.ID) && encryption.Key.Version > 0 && dispatchHashPattern.MatchString(encryption.Key.Hash) && (encryption.Profile == secure.PGPEncryptMDC || encryption.Profile == secure.PGPEncryptAEAD))
	return d.Schema == 2 && ValidFTPSFilename(d.Filename) && validEncryption && validFTPSBinding(d.Binding) && d.Transfer == nil && ssh.Address == "" && ssh.User == "" && len(ssh.Host.Wire) == 0 && ssh.Host.Fingerprint == "" && ssh.KeyFile == "" && ssh.KeyFingerprint == "" && validFTPSDefinition(d.FTPS, d.Directory)
}

func ftpsStagingPath(d *store.Delivery, spec *Definition) string {
	return path.Join(spec.FTPS.StagingDirectory, ".freightctl-"+d.ID+".partial")
}

func ftpsEffect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	f := spec.FTPS
	dest := f.Destination
	return &store.OutboundDispatchEffect{Protocol: "ftps", Address: dest.Address, User: dest.User, Directory: spec.Directory, Filename: spec.Filename, FinalPath: finalPath(d, spec), Encryption: spec.Encryption, Workflow: spec.Binding, FTPS: &store.OutboundFTPSEffect{Mode: dest.Mode, ServerName: dest.ServerName, CASHA256: dest.CASHA256, CAReferenceHash: secure.Digest([]byte(dest.CAFile)), PasswordReferenceHash: secure.Digest([]byte(dest.PasswordFile)), StagingPath: ftpsStagingPath(d, spec), ReceiverContract: f.ReceiverContract}}
}

// ftpsReceipt records what the receiver showed. certificateNotAfter, when
// known, is when the certificate the receiver presented expires: Attention
// warns from it before the partner's certificate stops deliveries.
func ftpsReceipt(d *store.Delivery, spec *Definition, reconciled bool, certificateNotAfter time.Time) json.RawMessage {
	value := map[string]any{"code": "remote_file_integrity_observed", "protocol": "ftps", "path": finalPath(d, spec), "size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "ca_sha256": spec.FTPS.Destination.CASHA256, "receiver_contract_sha256": spec.FTPS.ReceiverContract.DocumentSHA256, "upload_completion_acknowledged": !reconciled, "readback_completion_acknowledged": true, "rename_acknowledged": !reconciled, "file_fsync_acknowledged": false, "reconciled": reconciled, "business_acceptance": "unknown", "directory_power_loss_durability": "not established"}
	if !certificateNotAfter.IsZero() {
		value["receiver_certificate_not_after"] = certificateNotAfter.UTC().Format(time.RFC3339)
	}
	addEncryptionReceipt(value, spec.Transfer)
	result, _ := json.Marshal(value)
	return result
}

// workFTPS shares Work's lease, sending place, exact custody handle and
// authority checks.
//
// The partner's agreement (FTPSReceiverContract) says that its staging folder
// is private: nobody takes a file from there before it is renamed. So an upload
// into it that breaks off can be repeated, and goes on where it stopped (REST).
// The file is read back from there before the publishing intent is committed.
// From RNFR on nobody can be sure any more, and nothing is sent again.
//
// stages says whether an earlier attempt has begun the file, and is kept up to
// date for whoever ends this one.
func (s *Service) workFTPS(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File, stages *[]begunStage) (*store.Delivery, error) {
	retry := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, d.ID, owner, fence, "retry", observationWith(code, *stages))
	}
	client, err := ftpsclient.New(ctx, spec.FTPS.Destination, check)
	if err != nil {
		return retry(receiverRefusal(err))
	}
	defer client.Close()
	stage, begun := ftpsStagingPath(d, spec), int64(0)
	var refused *ftpsclient.ReplyError
	if len(*stages) > 0 {
		if last := (*stages)[0]; last.Bytes != nil {
			begun, err = client.Size(stage)
			if begun = min(begun, *last.Bytes); begun > spec.Source.Size {
				begun = 0
			}
		} else {
			err = client.DeleteStage(stage)
		}
		if errors.As(err, &refused) {
			begun = 0 // it is not there, or the server cannot say: STOR replaces it
		} else if err != nil {
			return retry("receiver_connection_failed")
		}
	}
	sent := begun
	*stages = []begunStage{{Fence: fence, Bytes: &sent}}
	if begun < spec.Source.Size || spec.Source.Size == 0 {
		done, err := client.StoreStage(stage, source, spec.Source.Size, begun, spec.Source.SHA256)
		sent += done.BytesSent
		if err != nil {
			if begun > 0 && errors.As(err, &refused) {
				sent = 0 // perhaps it cannot continue a file: next time from the beginning
			}
			return retry("receiver_stage_write_failed")
		}
	}
	if err = client.RetrieveToStage(stage, io.Discard, spec.Source.Size, spec.Source.SHA256); errors.Is(err, ftpsclient.ErrIntegrity) {
		sent = 0
		return retry("receiver_stage_integrity_failed")
	} else if err != nil {
		return retry("receiver_stage_read_failed")
	}
	d, err = s.transition(ctx, scope, d.ID, owner, fence, "publishing", observation("ftps_rename_intent_committed"))
	if err != nil {
		// An unconfirmed commit may already be publishing. Never try to convert
		// that uncertainty into retry or send bytes without confirmed intent.
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, d.ID, owner, fence, "ambiguous", observation(code))
	}
	if err = client.Rename(stage, finalPath(d, spec)); err != nil {
		return ambiguous("ftps_rename_outcome_uncertain")
	}
	if err = client.RetrieveToStage(finalPath(d, spec), io.Discard, spec.Source.Size, spec.Source.SHA256); err != nil {
		return ambiguous("ftps_final_integrity_uncertain")
	}
	return s.transition(ctx, scope, d.ID, owner, fence, "succeeded", ftpsReceipt(d, spec, false, client.PeerCertificateNotAfter()))
}

func observeFTPS(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) error {
	client, err := ftpsclient.New(ctx, spec.FTPS.Destination, check)
	if err != nil {
		return err
	}
	defer client.Close()
	// Retrieval has no file-mutating command. Missing/mismatched bytes leave the
	// old outcome ambiguous; even matching bytes do not invent an RNTO reply.
	return client.RetrieveToStage(finalPath(d, spec), io.Discard, spec.Source.Size, spec.Source.SHA256)
}

// receiverRefusal names why the receiver could not be reached safely: the
// partner's certificate expired (or is not yet valid), is from another
// authority than the pinned one, or names another server. Anything else is
// a connection failure. The delivery retries in every case, since a renewed
// certificate or a fixed network lets the next attempt through.
func receiverRefusal(err error) string {
	switch {
	case errors.Is(err, secure.ErrPeerCertificateExpired):
		return "receiver_certificate_expired"
	case errors.Is(err, secure.ErrPeerCertificateUntrusted):
		return "receiver_certificate_untrusted"
	case errors.Is(err, secure.ErrPeerCertificateNameMismatch):
		return "receiver_certificate_name_mismatch"
	}
	return "receiver_connection_failed"
}

// historicalFTPSCertificate reads the receiver certificate expiry a stored
// FTPS or WebDAV receipt recorded, or zero for receipts made before it was
// recorded.
func historicalFTPSCertificate(observation json.RawMessage) (time.Time, error) {
	var o struct {
		NotAfter *string `json:"receiver_certificate_not_after"`
	}
	if err := json.Unmarshal(observation, &o); err != nil {
		return time.Time{}, err
	}
	if o.NotAfter == nil {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, *o.NotAfter)
}
