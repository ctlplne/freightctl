package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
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

// errOtherBytes says that a partner's server holds something else than the file
// that was sent, as opposed to a line that broke while it was read.
var errOtherBytes = errors.New("the remote file is not the one that was sent")

func verifyRemote(ctx context.Context, client *sftp.Client, name string, spec *Definition, check func() error) error {
	st, err := client.Lstat(name)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != spec.Source.Size {
		return errOtherBytes
	}
	f, err := client.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != spec.Source.Size {
		return errOtherBytes
	}
	digest, err := ReadExactly(client, f, spec.Source.Size, nil, pace.Sparingly(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return check()
	}))
	if errors.Is(err, io.ErrUnexpectedEOF) {
		// So it says when the file ends too early, and also when the line broke.
		// Then the server answers no more.
		if _, e := client.Lstat(name); e == nil || answered(e) {
			return errOtherBytes
		}
	}
	if errors.Is(err, ErrRemoteGrew) {
		return errOtherBytes
	}
	if err != nil {
		return err
	}
	if digest != spec.Source.SHA256 {
		return errOtherBytes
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
func (s *Service) giveBack(ctx context.Context, scope store.Scope, id, owner string, fence int64, why string, stages []begunStage) *store.Delivery {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if d, err := s.transition(ctx, scope, id, owner, fence, "retry", observationWith(why, stages)); err == nil {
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
	place := func(ctx context.Context) (func() error, func(), error) {
		return s.Custody.DB.DeliveryWorkerSlot(ctx, scope)
	}
	slot := place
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
	// stages are the temporary files that may be with the partner right now.
	stages := stagesOf(d.Observation)
	defer func() {
		switch {
		case err == nil:
		case ctx.Err() == context.DeadlineExceeded:
			if late := s.giveBack(asked, scope, id, owner, fence, "attempt_time_exceeded", stages); late != nil {
				d, err = late, nil
			}
		case asked.Err() != nil:
			s.giveBack(asked, scope, id, owner, fence, "attempt_interrupted", stages)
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
		return s.transition(ctx, scope, id, owner, fence, "retry", observationWith(code, stages))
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
		slotCheck, release, err = place(ctx)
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
		return s.workDAV(ctx, scope, d, spec, owner, fence, check, source, &stages)
	}
	if spec.FTPS != nil {
		return s.workFTPS(ctx, scope, d, spec, owner, fence, check, source, &stages)
	}
	client, stream, err := OpenSFTP(ctx, spec.Destination)
	if err != nil {
		// A host key other than the pinned one is named, with the key the
		// receiver showed: it needs the partner, not the network, before a
		// new destination version.
		var changed *secure.PeerHostKeyChanged
		if errors.As(err, &changed) {
			return s.transition(ctx, scope, id, owner, fence, "retry", hostKeyChangedObservation(changed.Presented, stages))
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
			stages = removeStages(client, spec, id, stages) // nobody will go on with them
			return s.transition(ctx, scope, id, owner, fence, "blocked", observationWith("reserved_destination_exists_or_unreadable", stages))
		}
		removeStages(client, spec, id, stages)
		return s.reconcileReserved(ctx, scope, id, owner, fence, check, func(d *store.Delivery) json.RawMessage { return receipt(d, spec, true) })
	}
	temp := stagePath(spec, id, fence)
	remote, kept, err := openStage(client, spec, id, fence, &stages)
	if err != nil {
		return stageFailure("receiver_stage_open_failed")
	}
	defer remote.Close()
	stages[0].Bytes = &kept
	// useless is for a temporary file that no other attempt can go on with.
	useless := func(next, code string) (*store.Delivery, error) {
		remote.Close()
		stages = removeStages(client, spec, id, stages)
		return s.transition(ctx, scope, id, owner, fence, next, observationWith(code, stages))
	}
	if err = remote.Chmod(0600); err != nil {
		return stageFailure("receiver_stage_mode_failed")
	}
	out := &outgoing{from: source, left: spec.Source.Size - kept, hash: secure.NewDigest(), glance: orHangUp(pace.Sparingly(check), func() { stream.Close() })}
	if _, err = io.CopyN(out.hash, source, kept); err != nil {
		return stageFailure("source_read_failed")
	}
	_, err = remote.ReadFromWithConcurrency(out, underWay)
	if confirmed, e := remote.Seek(0, io.SeekCurrent); e == nil {
		kept = confirmed
	}
	switch {
	case out.refused != nil:
		return nil, out.refused
	case out.broken != nil:
		return stageFailure("source_read_failed")
	case err != nil:
		return stageFailure("receiver_stage_write_failed")
	}
	if fmt.Sprintf("%x", out.hash.Sum(nil)) != spec.Source.SHA256 {
		return useless("blocked", "source_changed_during_delivery")
	}
	if err = remote.Sync(); err != nil {
		return stageFailure("receiver_file_sync_failed")
	}
	if err = remote.Close(); err != nil {
		return stageFailure("receiver_stage_close_failed")
	}
	if err = verifyRemote(ctx, client, temp, spec, check); errors.Is(err, errOtherBytes) {
		return useless("retry", "receiver_stage_integrity_failed")
	} else if err != nil {
		return stageFailure("receiver_stage_read_failed")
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

// LookLimit is how long one look at a partner's server may last: the file
// crosses the line once.
func LookLimit(size int64) time.Duration {
	return 90*time.Second + time.Duration(size/slowestLine)*time.Second
}

// Reconcile looks at the partner's server for the outcome of an uncertain
// publication, and settles it if the exact file is there. It never sends,
// creates, renames or removes remote bytes. A missing file cannot prove that
// the partner never took it, so the outcome stays uncertain then.
//
// A look at a large file takes a while, so it holds no transaction and no lock
// meanwhile. If somebody changes the delivery in that time, this look counts
// for nothing.
func (s *Service) Reconcile(ctx context.Context, scope store.Scope, id string) (*store.Delivery, error) {
	d, wire, err := s.beginLook(ctx, scope, id)
	if err != nil || wire == nil {
		return d, err
	}
	looking, cancel := context.WithTimeout(ctx, LookLimit(wire.Source.Size))
	defer cancel()
	if looking, err = s.Custody.DB.Connecting(looking, scope.Tenant); err != nil {
		return nil, err
	}
	receipt, seen := s.look(looking, scope, d, wire, pace.Sparingly(func() error {
		t, now, spec, err := s.begin(looking, scope, id, false)
		if err != nil {
			return err
		}
		defer t.Tx.Rollback(looking)
		if now.Revision != d.Revision {
			return store.ErrRevision
		}
		return s.mayLook(looking, t, now, spec, true)
	}))

	ctx, cancel = context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, now, spec, err := s.begin(ctx, scope, id, true)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if now.State == "succeeded" {
		return now, t.Tx.Commit(ctx) // somebody else was quicker
	}
	if now.Revision != d.Revision {
		return nil, store.ErrRevision
	}
	if err = s.mayLook(ctx, t, now, spec, true); err != nil {
		return nil, err
	}
	if err = settleLook(ctx, t, now, receipt, seen); err != nil {
		return nil, err
	}
	return now, t.Tx.Commit(ctx)
}

// beginLook is the first part of Reconcile, in a transaction of its own.
func (s *Service) beginLook(ctx context.Context, scope store.Scope, id string) (*store.Delivery, *Definition, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, d, spec, err := s.begin(ctx, scope, id, true)
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	wire, err := s.uncertain(ctx, t, d, spec, true)
	if err != nil {
		return nil, nil, err
	}
	return d, wire, t.Tx.Commit(ctx)
}

// reconcile is Reconcile within one open transaction, for a caller whose
// receipt has to be written together with what the look showed.
func (s *Service) reconcile(ctx context.Context, t *store.Transaction, d *store.Delivery, spec *Definition, management bool) error {
	ctx, err := t.Connecting(ctx)
	if err != nil {
		return err
	}
	wire, err := s.uncertain(ctx, t, d, spec, management)
	if err != nil || wire == nil {
		return err
	}
	check := func() error { return s.mayLook(ctx, t, d, spec, management) }
	receipt, seen := s.look(ctx, t.Scope, d, wire, pace.Sparingly(check))
	if err = check(); err != nil {
		return err
	}
	return settleLook(ctx, t, d, receipt, seen)
}

// mayLook asks whether the caller may still look for this delivery.
func (s *Service) mayLook(ctx context.Context, t *store.Transaction, d *store.Delivery, spec *Definition, management bool) error {
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	// Looking for somebody else is what an operator is there for.
	if err := require(t, management && !t.CarriesOut()); err != nil {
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

// uncertain takes up an uncertain outcome, or a publication whose worker is
// gone, and returns the definition of what the partner should hold. It returns
// nil if there is nothing to look for: the outcome is known, or, as with AS2,
// the partner has no question for it.
func (s *Service) uncertain(ctx context.Context, t *store.Transaction, d *store.Delivery, spec *Definition, management bool) (*Definition, error) {
	if err := s.mayLook(ctx, t, d, spec, management); err != nil {
		return nil, err
	}
	wire := spec
	if spec.Encryption != nil {
		key, err := t.EncryptionKey(ctx, *spec.Encryption)
		if err != nil {
			return nil, err
		}
		artifact, err := t.DeliveryCiphertext(ctx, d.ID)
		if err != nil {
			return nil, err
		}
		if artifact.DefinitionHash != d.DefinitionHash || artifact.DeliveryID != d.ID || artifact.Proof.PrimaryFingerprint != key.Fingerprint || artifact.Proof.EncryptionFingerprint != key.Recipient.Fingerprint {
			return nil, store.ErrState
		}
		if wire, err = encryptedDefinition(spec, artifact); err != nil {
			return nil, err
		}
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	if d.State == "succeeded" {
		return nil, nil
	}
	if d.State != "ambiguous" && !(d.State == "publishing" && d.LeaseUntil != nil && !d.LeaseUntil.After(now)) {
		return nil, store.ErrState
	}
	if !management {
		if err = t.DeliveryObservationSlot(ctx); err != nil {
			return nil, err
		}
	}
	if d.State == "publishing" {
		previous := d.Revision
		d.Revision++
		d.State = "ambiguous"
		clearLease(d)
		d.Observation = observation("worker_lost_during_publication")
		if err = t.SaveDelivery(ctx, d, previous); err != nil {
			return nil, err
		}
	}
	if err = s.mayLook(ctx, t, d, spec, management); err != nil {
		return nil, err
	}
	if spec.AS2 != nil {
		return nil, nil
	}
	return wire, nil
}

// look asks the partner's server for the outcome of a delivery and returns the
// receipt for what it shows. An error means that it does not show the exact
// file, or could not be asked.
func (s *Service) look(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, check func() error) (json.RawMessage, error) {
	switch {
	case spec.AS1 != nil:
		return s.observeAS1(ctx, scope, d, spec, check)
	case spec.AS3 != nil:
		return observeAS3(ctx, d, spec, check)
	case spec.AS4 != nil:
		return s.observeAS4(ctx, scope, d, spec, check)
	case spec.OFTP2 != nil:
		return s.observeOFTP2(ctx, scope, d, spec, check)
	case spec.PeSIT != nil:
		return s.observePeSIT(ctx, scope, d, spec, check)
	case spec.S3 != nil:
		object, err := observeS3(ctx, d, spec, check)
		if err != nil {
			return nil, err
		}
		return s3Receipt(d, spec, s3Outcome{ETag: object.ETag, VersionID: object.VersionID}, true), nil
	case spec.AzureBlob != nil:
		blob, err := observeAzureBlob(ctx, d, spec, check)
		if err != nil {
			return nil, err
		}
		return azureBlobReceipt(d, spec, azureBlobOutcome{ETag: blob.ETag, VersionID: blob.VersionID}, true), nil
	case spec.GCS != nil:
		object, err := observeGCS(ctx, d, spec, check)
		if err != nil {
			return nil, err
		}
		return gcsReceipt(d, spec, gcsOutcome{Generation: object.Generation}, true), nil
	case spec.GraphDrive != nil:
		item, err := observeGraphDrive(ctx, d, spec, check)
		if err != nil {
			return nil, err
		}
		return graphDriveReceipt(d, spec, graphOutcome{ItemID: item.ID, ETag: item.ETag, QuickXor: item.QuickXor}, true), nil
	case spec.JetStream != nil:
		sequence, err := observeJetStream(ctx, d, spec, check)
		if err != nil {
			return nil, err
		}
		return jetstreamReceipt(d, spec, jetstreamOutcome{Sequence: sequence}, true), nil
	case spec.SMB != nil:
		return smbReceipt(d, spec, true), observeSMB(ctx, d, spec, check)
	case spec.DAV != nil:
		return davReceipt(d, spec, true, time.Time{}), observeDAV(ctx, d, spec, check)
	case spec.FTPS != nil:
		return ftpsReceipt(d, spec, true, time.Time{}), observeFTPS(ctx, d, spec, check)
	}
	client, stream, err := OpenSFTP(ctx, spec.Destination)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	defer client.Close()
	if err = remoteDirectory(client, spec.Directory); err != nil {
		return nil, err
	}
	return receipt(d, spec, true), verifyRemote(ctx, client, finalPath(d, spec), spec, check)
}

// settleLook records what a look showed: the exact file, or nothing sure. That
// it showed nothing is kept as well, without inventing a receipt.
func settleLook(ctx context.Context, t *store.Transaction, d *store.Delivery, receipt json.RawMessage, seen error) error {
	if seen != nil {
		_, err := t.Append(ctx, "DeliveryReconciliationObserved", d.ID, map[string]any{"definition_hash": d.DefinitionHash, "state": d.State, "code": "remote_postcondition_not_confirmed", "fence": d.Fence})
		return err
	}
	previous := d.Revision
	d.Revision++
	d.State = "succeeded"
	d.Observation = receipt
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
