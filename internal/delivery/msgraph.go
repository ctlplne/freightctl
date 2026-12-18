package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// GraphDriveDefinition is the distinct schema15 profile: one accepted file
// becomes one file at Folder/<delivery id>-<filename> in one OneDrive for
// Business or SharePoint document library, written through Microsoft
// Graph. The folder is the part of the drive the receiver's operator
// granted; freightctl never names an item outside it.
type GraphDriveDefinition struct {
	Destination      secure.GraphDriveDestination     `json:"destination"`
	Folder           string                           `json:"folder"`
	ReceiverContract store.GraphDriveReceiverContract `json:"receiver_contract"`
}

func (g *GraphDriveDefinition) Valid() bool {
	if g == nil {
		return false
	}
	c := g.ReceiverContract
	return secure.ValidateGraphDriveDestination(g.Destination) == nil && len(g.Folder) <= 400 && secure.ValidGraphItemPath(g.Folder) &&
		c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Visibility == "deferred-commit-session" &&
		c.Overwrite == "conflict-fail" && c.Duplicates == "item-names-delivery-id" && c.Receipt == "quickxor-and-full-readback"
}

func graphItemPath(d *store.Delivery, spec *Definition) string {
	return spec.GraphDrive.Folder + "/" + d.ID + "-" + spec.Filename
}

// graphChunks is the number of upload requests (none for an empty file,
// whose single PUT is the commit).
func graphChunks(size int64) int64 {
	return (size + secure.GraphChunkSize - 1) / secure.GraphChunkSize
}

func graphDriveEffect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	g := spec.GraphDrive
	dest := g.Destination
	return &store.OutboundDispatchEffect{Protocol: "msgraph-drive", Address: dest.Address, User: dest.ClientID, Filename: spec.Filename, FinalPath: graphItemPath(d, spec),
		GraphDrive: &store.OutboundGraphDriveEffect{Profile: "freightctl-msgraph-drive-upload-v1", ServerName: dest.ServerName,
			TokenAddress: dest.TokenAddress, TokenServerName: dest.TokenServerName, ContentAddress: dest.ContentAddress, ContentServerName: dest.ContentServerName,
			CASHA256: dest.CASHA256, CAReferenceHash: secure.Digest([]byte(dest.CAFile)), CredentialReferenceHash: secure.Digest([]byte(dest.CredentialFile)),
			CredentialSHA256: dest.CredentialSHA256, Tenant: dest.Tenant, ClientID: dest.ClientID, DriveID: dest.DriveID, Folder: g.Folder, ReceiverContract: g.ReceiverContract}}
}

// graphOutcome is what an attempt observed. A reconciliation only reads,
// so it never claims the commit answer.
type graphOutcome struct {
	ItemID    string
	ETag      string
	QuickXor  string
	Committed bool
	// NotAfter is when the Graph API host's certificate the upload saw
	// expires; zero for a receipt reconciled by reading the item back.
	NotAfter time.Time
}

func graphDriveReceipt(d *store.Delivery, spec *Definition, o graphOutcome, reconciled bool) json.RawMessage {
	value := map[string]any{"code": "msgraph_drive_integrity_observed", "protocol": "msgraph-drive", "drive_id": spec.GraphDrive.Destination.DriveID,
		"item_path": graphItemPath(d, spec), "item_id": o.ItemID, "etag": o.ETag, "quickxor": o.QuickXor, "size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256,
		"chunks": graphChunks(spec.Source.Size), "commit_acknowledged": o.Committed && !reconciled, "readback_matched": true, "reconciled": reconciled,
		"business_acceptance": "unknown"}
	if notAfter := receiverNotAfterText(o.NotAfter); notAfter != "" && !reconciled {
		value["receiver_certificate_not_after"] = notAfter
	}
	result, _ := json.Marshal(value)
	return result
}

func historicalGraphOutcome(raw json.RawMessage) (graphOutcome, bool, error) {
	var h struct {
		ItemID    *string `json:"item_id"`
		ETag      *string `json:"etag"`
		QuickXor  *string `json:"quickxor"`
		Committed *bool   `json:"commit_acknowledged"`
		Reconcile *bool   `json:"reconciled"`
		NotAfter  *string `json:"receiver_certificate_not_after"`
	}
	if json.Unmarshal(raw, &h) != nil || h.ItemID == nil || h.ETag == nil || h.QuickXor == nil || h.Committed == nil || h.Reconcile == nil {
		return graphOutcome{}, false, store.ErrState
	}
	notAfter, ok := historicalReceiverNotAfter(h.NotAfter)
	if !ok {
		return graphOutcome{}, false, store.ErrState
	}
	return graphOutcome{ItemID: *h.ItemID, ETag: *h.ETag, QuickXor: *h.QuickXor, Committed: *h.Committed, NotAfter: notAfter}, *h.Reconcile, nil
}

func graphDriveClient(ctx context.Context, d *store.Delivery, spec *Definition, source *os.File, check func() error) (*secure.GraphDriveDeliveryClient, error) {
	return secure.NewGraphDriveDeliveryClient(ctx, spec.GraphDrive.Destination, graphItemPath(d, spec), d.ID, spec.Source.Size, spec.Source.SHA256, source, check)
}

// workGraphDrive uploads every byte into a deferred-commit session while
// the delivery is still staging: an uncommitted session is invisible, so a
// broken attempt is retried and the next one opens a new session. The
// publish intent is committed before the commit request, the one call
// that makes the file visible; after it every failure is ambiguous and only
// a read-only reconciliation can resolve it.
func (s *Service) workGraphDrive(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	client, err := graphDriveClient(ctx, d, spec, source, check)
	switch {
	case errors.Is(err, secure.ErrGraphTrust):
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("graph_trust_reference_changed"))
	case err != nil:
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("graph_receiver_unavailable"))
	}
	defer client.Close()
	refused := func(err error, otherwise string) (*store.Delivery, error) {
		switch {
		case errors.Is(err, secure.ErrGraphDenied):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("graph_access_denied"))
		case errors.Is(err, secure.ErrGraphCredential):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("graph_credentials_refused"))
		case errors.Is(err, secure.ErrGraphNotFound):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("graph_drive_missing"))
		case errors.Is(err, secure.ErrGraphBusy):
			return s.transition(ctx, scope, id, owner, fence, "retry", observation("graph_receiver_busy"))
		}
		return s.transition(ctx, scope, id, owner, fence, "retry", observation(otherwise))
	}
	// The name belongs to exactly this delivery. An item there that reads
	// back as exactly its bytes was committed by an earlier attempt whose
	// record was lost (a database restored from a backup taken before the
	// commit): record it rather than upload a second copy. Anything else was
	// written by someone else; never replace it.
	if err = client.RequireAbsent(ctx); errors.Is(err, secure.ErrGraphOccupied) {
		if read, verr := client.VerifyFinal(ctx); verr == nil {
			return s.reconcileReserved(ctx, scope, id, owner, fence, check, func(d *store.Delivery) json.RawMessage {
				return graphDriveReceipt(d, spec, graphOutcome{ItemID: read.ID, ETag: read.ETag, QuickXor: read.QuickXor}, true)
			})
		}
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("graph_item_occupied"))
	} else if err != nil {
		return refused(err, "graph_receiver_unavailable")
	}
	upload, err := client.Upload(ctx, source)
	if errors.Is(err, secure.ErrGraphOccupied) {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("graph_item_occupied"))
	} else if err != nil {
		return refused(err, "graph_upload_incomplete")
	}
	d, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("graph_commit_intent_committed"))
	if err != nil {
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(code))
	}
	if err = check(); err != nil {
		return ambiguous("graph_commit_authority_unconfirmed")
	}
	committed, err := client.Commit(ctx, upload)
	if errors.Is(err, secure.ErrGraphOccupied) {
		return ambiguous("graph_commit_refused_item_exists")
	} else if err != nil {
		return ambiguous("graph_commit_outcome_uncertain")
	}
	read, err := client.VerifyFinal(ctx)
	if err != nil || read.ID != committed.ID {
		return ambiguous("graph_readback_uncertain")
	}
	return s.transition(ctx, scope, id, owner, fence, "succeeded", graphDriveReceipt(d, spec, graphOutcome{ItemID: read.ID, ETag: read.ETag, QuickXor: read.QuickXor, Committed: true, NotAfter: client.PeerCertificateNotAfter()}, false))
}

// observeGraphDrive performs only GETs of the exact item and its content.
// No session or commit is reachable from here.
func observeGraphDrive(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) (*secure.GraphItem, error) {
	client, err := graphDriveClient(ctx, d, spec, nil, check)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.VerifyFinal(ctx)
}

// GraphCollectionSource is read-only: a registered connection that names
// one OneDrive or SharePoint drive and the three pinned Microsoft services.
// The connection's directory ("/<folder>") is the one folder collection
// reads files from, by name. It cannot be used as a delivery endpoint.
type GraphCollectionSource struct {
	Schema      int                          `json:"schema_version"`
	Destination secure.GraphDriveDestination `json:"destination"`
}

func (g *GraphCollectionSource) Valid() bool {
	return g != nil && g.Schema == 1 && secure.ValidateGraphDriveDestination(g.Destination) == nil
}

// GraphCollectionFolder is the drive folder a connection directory names.
func GraphCollectionFolder(directory string) (string, bool) {
	folder, ok := strings.CutPrefix(directory, "/")
	return folder, ok && len(folder) <= 400 && secure.ValidGraphItemPath(folder)
}

// OpenGraphCollectionPeer reads a manifest and files by name from the
// connection's folder, with the same bounded, verified copy as DAV
// collection: every byte is checked against the manifest's SHA-256, and
// against Microsoft's QuickXorHash at the end of each file.
func OpenGraphCollectionPeer(ctx context.Context, definition *GraphCollectionSource, directory string, check func() error) (*DAVCollectionPeer, error) {
	canonical, err := vpath.Canonical(directory)
	folder, ok := GraphCollectionFolder(directory)
	if !definition.Valid() || check == nil || err != nil || canonical != directory || vpath.ControlPath(directory) || !ok {
		return nil, ErrInput
	}
	client, err := secure.NewGraphDriveReadClient(ctx, definition.Destination, folder, check)
	if err != nil {
		return nil, err
	}
	return newDAVCollectionPeer(ctx, client, directory), nil
}
