package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/pace"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/tracecontext"
	"github.com/pkg/sftp"
)

func remoteDirectory(client *sftp.Client, directory string) error {
	current := "/"
	for _, part := range strings.Split(strings.TrimPrefix(directory, "/"), "/") {
		if part != "" {
			current = path.Join(current, part)
		}
		st, err := client.Lstat(current)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("approved remote directory is unavailable or unsafe")
		}
	}
	return nil
}
func verifyRemote(ctx context.Context, client *sftp.Client, name string, spec *Definition, check func() error) error {
	st, err := client.Lstat(name)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != spec.Source.Size {
		return errors.New("remote file differs")
	}
	f, err := client.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != spec.Source.Size {
		return errors.New("remote descriptor differs")
	}
	digest, err := ReadExactly(client, f, spec.Source.Size, nil, pace.Sparingly(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return check()
	}))
	if err != nil {
		return err
	}
	if digest != spec.Source.SHA256 {
		return errors.New("remote digest differs")
	}
	return f.Close()
}
func receipt(d *store.Delivery, spec *Definition, reconciled bool) json.RawMessage {
	value := map[string]any{"code": "remote_file_integrity_observed", "path": finalPath(d, spec), "size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "host_fingerprint": spec.Destination.Host.Fingerprint, "file_fsync_acknowledged": !reconciled, "reconciled": reconciled, "business_acceptance": "unknown", "directory_power_loss_durability": "not established"}
	addEncryptionReceipt(value, spec.Transfer)
	result, _ := json.Marshal(value)
	return result
}

// admit asks for the current approvals before a sending place is taken.
func (s *Service) admit(ctx context.Context, scope store.Scope, id string) (*Definition, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	t, _, planned, err := s.begin(ctx, scope, id, false)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.CheckExecutionBinding(ctx, planned.Binding); err != nil {
		return nil, err
	}
	if err = t.CheckOutboundDispatch(ctx, id); err != nil {
		return nil, err
	}
	return planned, t.Tx.Commit(ctx)
}

// A worker that disappears gives its delivery up when its lease runs out. The
// first minute that is soon, so that small files are not held up. An attempt
// that has lasted longer gets longer leases, because each renewal is an event
// and a large file on a slow line would leave thousands of them.
const (
	shortLease = 30 * time.Second
	longLease  = 2 * time.Minute
)

// holdLease keeps the lease of a running attempt until stop closes or ctx ends.
// Every five seconds it asks whether the attempt may go on at all; it renews
// when a third of the lease has passed.
func (s *Service) holdLease(ctx context.Context, stop <-chan struct{}, scope store.Scope, id, owner string, fence int64) error {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	began := time.Now()
	renewed, lease, renewal := began, shortLease, "renew"
	for {
		select {
		case <-stop:
			return nil
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		if time.Since(renewed) < lease/3 {
			if err := s.checkLease(ctx, scope, id, owner, fence); err != nil {
				return err
			}
			continue
		}
		if time.Since(began) > time.Minute {
			lease, renewal = longLease, "renew-long"
		}
		renewed = time.Now()
		if _, err := s.transition(ctx, scope, id, owner, fence, renewal, nil); err != nil {
			return err
		}
	}
}

// giveBack ends an attempt whose time is up, or whose worker was told to stop,
// and says so, instead of leaving the delivery to its lease. Nothing was
// published while it was staging; after that the partner may have the file. It
// returns nil if the attempt no longer held the delivery.
func (s *Service) giveBack(ctx context.Context, scope store.Scope, id, owner string, fence int64, why string) *store.Delivery {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if d, err := s.transition(ctx, scope, id, owner, fence, "retry", observation(why)); err == nil {
		return d
	}
	d, err := s.transition(ctx, scope, id, owner, fence, "ambiguous", observation("worker_lost_during_publication"))
	if err != nil {
		return nil
	}
	return d
}

// Work executes one intent, with one leased stream. It never scans unrelated
// actors or retries an uncertain publication. Calls may be safely scheduled again.
func (s *Service) Work(ctx context.Context, scope store.Scope, id string) (d *store.Delivery, err error) {
	// A refused lease renewal stops the attempt. The refusal is the cause
	// of that stop, so the attempt reports it (usually the fence: another
	// worker holds the lease) rather than a bare "context canceled".
	asked := ctx
	ctx, refuse := context.WithCancelCause(ctx)
	defer refuse(nil)
	defer func() {
		if err != nil && errors.Is(err, context.Canceled) {
			if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) && !errors.Is(cause, context.DeadlineExceeded) {
				err = cause
			}
		}
	}()
	// One attempt is one outbound span: AS2 and WebDAV receivers see its
	// traceparent, a child of the HTTPS work request when there is one.
	ctx, _, finish := tracecontext.Outbound(ctx, tracecontext.DeliveryAttempt)
	defer func() {
		finish(err != nil || d != nil && (d.State == "blocked" || d.State == "retry" || d.State == "ambiguous"))
	}()
	if ctx, err = s.Custody.DB.Connecting(ctx, scope.Tenant); err != nil {
		return nil, err
	}
	planned, err := s.admit(ctx, scope, id)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.limit(planned.Source.Size))
	defer cancel()
	slot := s.Custody.DB.DeliveryWorkerSlot
	if planned.Encryption != nil {
		slot = s.Custody.DB.EncryptionWorkerSlot
	}
	slotCheck, release, err := slot(ctx)
	if errors.Is(err, store.ErrLimit) {
		return nil, ErrBusy
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	owner := secure.NewID()
	d, spec, err := s.Claim(ctx, scope, id, owner)
	if err != nil {
		return nil, err
	}
	if d.State != "staging" {
		return d, nil
	}
	fence := d.Fence
	defer func() {
		switch {
		case err == nil:
		case ctx.Err() == context.DeadlineExceeded:
			if late := s.giveBack(asked, scope, id, owner, fence, "attempt_time_exceeded"); late != nil {
				d, err = late, nil
			}
		case asked.Err() != nil:
			s.giveBack(asked, scope, id, owner, fence, "attempt_interrupted")
		}
	}()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.holdLease(ctx, stop, scope, id, owner, fence); err != nil {
			refuse(err)
		}
	}()
	defer func() { close(stop); cancel(); <-done }()
	check := func() error {
		if err := slotCheck(); err != nil {
			return err
		}
		return s.checkLease(ctx, scope, id, owner, fence)
	}
	// Keep stage failures retryable only before the external publication intent.
	stageFailure := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "retry", observation(code))
	}
	if spec.Source.Size > s.Custody.MaxFile {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("file_budget_exceeded"))
	}
	if code := unreachable(ctx, spec); code != "" {
		return stageFailure(code)
	}
	if spec.AS2 != nil {
		return s.workAS2(ctx, scope, d, spec.AS2, owner, fence, check)
	}
	var source *os.File
	if spec.Encryption != nil {
		spec, source, err = s.prepareCiphertext(ctx, scope, d, spec, check)
		if err != nil {
			return stageFailure("encryption_preparation_unavailable")
		}
		release()
		release = nil
		slotCheck, release, err = s.Custody.DB.DeliveryWorkerSlot(ctx)
		if err != nil {
			source.Close()
			return stageFailure("delivery_capacity_unavailable")
		}
	} else {
		_, source, err = s.Custody.Download(ctx, scope, d.FileID)
		if err != nil {
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("source_not_verified"))
		}
	}
	defer source.Close()
	if spec.AS1 != nil {
		return s.workAS1(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.AS3 != nil {
		return s.workAS3(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.AzureBlob != nil {
		return s.workAzureBlob(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.GCS != nil {
		return s.workGCS(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.SMB != nil {
		return s.workSMB(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.AS4 != nil {
		return s.workAS4(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.OFTP2 != nil {
		return s.workOFTP2(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.PeSIT != nil {
		return s.workPeSIT(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.GraphDrive != nil {
		return s.workGraphDrive(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.S3 != nil {
		return s.workS3(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.JetStream != nil {
		return s.workJetStream(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.DAV != nil {
		return s.workDAV(ctx, scope, d, spec, owner, fence, check, source)
	}
	if spec.FTPS != nil {
		return s.workFTPS(ctx, scope, d, spec, owner, fence, check, source)
	}
	client, stream, err := OpenSFTP(ctx, spec.Destination)
	if err != nil {
		// A host key other than the pinned one is named, with the key the
		// receiver showed: it needs the partner, not the network, before a
		// new destination version.
		var changed *secure.PeerHostKeyChanged
		if errors.As(err, &changed) {
			return s.transition(ctx, scope, id, owner, fence, "retry", hostKeyChangedObservation(changed.Presented))
		}
		if errors.Is(err, secure.ErrPeerHostKeyChanged) {
			return stageFailure("receiver_host_key_changed")
		}
		return stageFailure("receiver_connection_failed")
	}
	defer stream.Close()
	defer client.Close()
	if err = remoteDirectory(client, spec.Directory); err != nil {
		return stageFailure("receiver_directory_unsafe")
	}
	if value, ok := client.HasExtension("fsync@openssh.com"); !ok || value != "1" {
		return stageFailure("receiver_fsync_required")
	}
	if value, ok := client.HasExtension("hardlink@openssh.com"); !ok || value != "1" {
		return stageFailure("receiver_atomic_link_required")
	}
	final := finalPath(d, spec)
	if _, err = client.Lstat(final); !os.IsNotExist(err) {
		// The final name is reserved for this intent alone: its ID is in the
		// name. If it already holds exactly the approved bytes, an earlier
		// attempt published them and this record lost that fact, for example
		// after the database was restored from a backup taken before the
		// publication. Record what the receiver shows, as read-only
		// reconciliation would (no fsync claimed), instead of sending a
		// second copy. Anything else at that name still blocks, untouched.
		if err != nil || verifyRemote(ctx, client, final, spec, check) != nil {
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("reserved_destination_exists_or_unreadable"))
		}
		return s.reconcileReserved(ctx, scope, id, owner, fence, check, func(d *store.Delivery) json.RawMessage { return receipt(d, spec, true) })
	}
	temp := path.Join(spec.Directory, ".freightctl-"+id+"-"+strconv.FormatInt(fence, 10)+".partial")
	remote, err := client.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return stageFailure("receiver_stage_open_failed")
	}
	defer remote.Close() // Sealed or uncertain remote temporary files are retained, never guessed away.
	if err = remote.Chmod(0600); err != nil {
		return stageFailure("receiver_stage_mode_failed")
	}
	out := &outgoing{from: source, left: spec.Source.Size, hash: secure.NewDigest(), glance: orHangUp(pace.Sparingly(check), func() { stream.Close() })}
	_, err = remote.ReadFromWithConcurrency(out, underWay)
	switch {
	case out.refused != nil:
		return nil, out.refused
	case out.broken != nil:
		return stageFailure("source_read_failed")
	case err != nil:
		return stageFailure("receiver_stage_write_failed")
	}
	if fmt.Sprintf("%x", out.hash.Sum(nil)) != spec.Source.SHA256 {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("source_changed_during_delivery"))
	}
	if err = remote.Sync(); err != nil {
		return stageFailure("receiver_file_sync_failed")
	}
	if err = remote.Close(); err != nil {
		return stageFailure("receiver_stage_close_failed")
	}
	if err = verifyRemote(ctx, client, temp, spec, check); err != nil {
		return stageFailure("receiver_stage_integrity_failed")
	}
	// The committed publishing transition comes BEFORE the first visible effect.
	// A lost acknowledgment or worker lease now requires read-only reconciliation.
	d, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("atomic_publication_pending"))
	if err != nil {
		// No final operation has been attempted by this invocation. Record a
		// stage failure only if the locked durable row is still staging under
		// this live owner/fence. A lost commit acknowledgment may instead have
		// left it publishing; transition refuses to move that state to retry.
		// Preserve the original error even when failure recording succeeds.
		if failed, recordErr := stageFailure("publication_intent_not_confirmed"); recordErr == nil {
			return failed, err
		}
		return nil, err
	}
	if err = check(); err != nil {
		return nil, err
	}
	// OpenSSH's hardlink extension fails atomically if the final name exists. This
	// narrow profile deliberately requires it instead of overwrite-capable rename.
	if err = client.Link(temp, final); err != nil {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation("publication_outcome_uncertain"))
	}
	if err = verifyRemote(ctx, client, final, spec, check); err != nil {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation("publication_receipt_uncertain"))
	}
	// Removing the staging link cannot remove the final link. Failure retains it.
	_ = client.Remove(temp)
	return s.transition(ctx, scope, id, owner, fence, "succeeded", receipt(d, spec, false))
}

// Reconcile never sends, creates, renames or removes remote bytes. A missing file
// cannot prove the receiver never consumed it; ambiguity is retained in that case.
func (s *Service) Reconcile(ctx context.Context, scope store.Scope, id string) (*store.Delivery, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, d, spec, err := s.begin(ctx, scope, id, true)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = s.reconcile(ctx, t, d, spec, true); err != nil {
		return nil, err
	}
	return d, t.Tx.Commit(ctx)
}

func (s *Service) reconcile(ctx context.Context, t *store.Transaction, d *store.Delivery, spec *Definition, management bool) error {
	ctx, err := t.Connecting(ctx)
	if err != nil {
		return err
	}
	check := func() error {
		if err := t.Reauthorize(ctx); err != nil {
			return err
		}
		if err := require(t, management); err != nil {
			return err
		}
		if err := t.CheckExecutionObservationBinding(ctx, spec.Binding); err != nil {
			return err
		}
		if err := t.FileAccessible(ctx, d.FileID); err != nil {
			return err
		}
		if spec.Encryption != nil {
			if _, err := t.EncryptionKey(ctx, *spec.Encryption); err != nil {
				return err
			}
		}
		return s.storage(spec)
	}
	if err := check(); err != nil {
		return err
	}
	if spec.Encryption != nil {
		key, err := t.EncryptionKey(ctx, *spec.Encryption)
		if err != nil {
			return err
		}
		artifact, err := t.DeliveryCiphertext(ctx, d.ID)
		if err != nil {
			return err
		}
		if artifact.DefinitionHash != d.DefinitionHash || artifact.DeliveryID != d.ID || artifact.Proof.PrimaryFingerprint != key.Fingerprint || artifact.Proof.EncryptionFingerprint != key.Recipient.Fingerprint {
			return store.ErrState
		}
		spec, err = encryptedDefinition(spec, artifact)
		if err != nil {
			return err
		}
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if d.State == "succeeded" {
		return nil
	}
	if d.State != "ambiguous" && !(d.State == "publishing" && d.LeaseUntil != nil && !d.LeaseUntil.After(now)) {
		return store.ErrState
	}
	if !management {
		if err = t.DeliveryObservationSlot(ctx); err != nil {
			return err
		}
	}
	if d.State == "publishing" {
		previous := d.Revision
		d.Revision++
		d.State = "ambiguous"
		clearLease(d)
		d.Observation = observation("worker_lost_during_publication")
		if err = t.SaveDelivery(ctx, d, previous); err != nil {
			return err
		}
	}
	if err = check(); err != nil {
		return err
	}
	glance := pace.Sparingly(check)
	if spec.AS2 != nil {
		// This profile has no read-only peer receipt query. Preserve an
		// ambiguous result or the sealed MDN already recorded by Work.
		return nil
	}
	var sequence uint64
	var receiptObserved json.RawMessage
	var object *secure.S3Object
	var blob *secure.AzureObject
	var gcsObject *secure.GCSObject
	var graphItem *secure.GraphItem
	if spec.AS1 != nil {
		receiptObserved, err = s.observeAS1(ctx, t.Scope, d, spec, glance)
	} else if spec.AS3 != nil {
		receiptObserved, err = observeAS3(ctx, d, spec, glance)
	} else if spec.S3 != nil {
		object, err = observeS3(ctx, d, spec, glance)
	} else if spec.AzureBlob != nil {
		blob, err = observeAzureBlob(ctx, d, spec, glance)
	} else if spec.GCS != nil {
		gcsObject, err = observeGCS(ctx, d, spec, glance)
	} else if spec.GraphDrive != nil {
		graphItem, err = observeGraphDrive(ctx, d, spec, glance)
	} else if spec.SMB != nil {
		err = observeSMB(ctx, d, spec, glance)
	} else if spec.AS4 != nil {
		receiptObserved, err = s.observeAS4(ctx, t.Scope, d, spec, glance)
	} else if spec.OFTP2 != nil {
		receiptObserved, err = s.observeOFTP2(ctx, t.Scope, d, spec, glance)
	} else if spec.PeSIT != nil {
		receiptObserved, err = s.observePeSIT(ctx, t.Scope, d, spec, glance)
	} else if spec.JetStream != nil {
		sequence, err = observeJetStream(ctx, d, spec, glance)
	} else if spec.DAV != nil {
		err = observeDAV(ctx, d, spec, glance)
	} else if spec.FTPS != nil {
		err = observeFTPS(ctx, d, spec, glance)
	} else {
		var client *sftp.Client
		var stream io.Closer
		client, stream, err = OpenSFTP(ctx, spec.Destination)
		if err == nil {
			defer stream.Close()
			defer client.Close()
			if err = remoteDirectory(client, spec.Directory); err == nil {
				err = verifyRemote(ctx, client, finalPath(d, spec), spec, glance)
			}
		}
	}
	if err != nil { // Observation failure is itself retained, without inventing a receipt.
		if err = check(); err != nil {
			return err
		}
		if _, err = t.Append(ctx, "DeliveryReconciliationObserved", d.ID, map[string]any{"definition_hash": d.DefinitionHash, "state": d.State, "code": "remote_postcondition_not_confirmed", "fence": d.Fence}); err != nil {
			return err
		}
		// The previous publishing->ambiguous transition, if any, still commits.
		return nil
	}
	if err = check(); err != nil {
		return err
	}
	previous := d.Revision
	d.Revision++
	d.State = "succeeded"
	d.Observation = receipt(d, spec, true)
	if spec.DAV != nil {
		d.Observation = davReceipt(d, spec, true, time.Time{})
	}
	if spec.FTPS != nil {
		d.Observation = ftpsReceipt(d, spec, true, time.Time{})
	}
	if spec.JetStream != nil {
		d.Observation = jetstreamReceipt(d, spec, jetstreamOutcome{Sequence: sequence}, true)
	}
	if spec.AS1 != nil || spec.AS3 != nil || spec.AS4 != nil || spec.OFTP2 != nil || spec.PeSIT != nil {
		d.Observation = receiptObserved
	}
	if spec.AzureBlob != nil {
		d.Observation = azureBlobReceipt(d, spec, azureBlobOutcome{ETag: blob.ETag, VersionID: blob.VersionID}, true)
	}
	if spec.GCS != nil {
		d.Observation = gcsReceipt(d, spec, gcsOutcome{Generation: gcsObject.Generation}, true)
	}
	if spec.GraphDrive != nil {
		d.Observation = graphDriveReceipt(d, spec, graphOutcome{ItemID: graphItem.ID, ETag: graphItem.ETag, QuickXor: graphItem.QuickXor}, true)
	}
	if spec.SMB != nil {
		d.Observation = smbReceipt(d, spec, true)
	}
	if spec.S3 != nil {
		d.Observation = s3Receipt(d, spec, s3Outcome{ETag: object.ETag, VersionID: object.VersionID}, true)
	}
	return t.SaveDelivery(ctx, d, previous)
}

// reconcileReserved records a delivery whose own reserved destination
// already holds exactly its approved bytes. The name is this delivery's
// alone (its ID is in it), so an earlier attempt published them and this
// record lost that fact, for example after the database was restored from
// a backup taken before the publication. It says what the receiver shows,
// as read-only reconciliation would (nothing written, no fsync or commit
// claimed for this attempt), instead of sending a second copy. The caller
// has already verified the bytes; anything else at the name stays blocked,
// untouched. PostgreSQL accepts only a reconciled receipt after this
// publishing label (migration 156 for the object stores).
func (s *Service) reconcileReserved(ctx context.Context, scope store.Scope, id, owner string, fence int64, check func() error, receipt func(*store.Delivery) json.RawMessage) (*store.Delivery, error) {
	d, err := s.transition(ctx, scope, id, owner, fence, "publishing", observation("reserved_destination_already_published"))
	if err != nil {
		return nil, err
	}
	if err = check(); err != nil {
		return nil, err
	}
	return s.transition(ctx, scope, id, owner, fence, "succeeded", receipt(d))
}
