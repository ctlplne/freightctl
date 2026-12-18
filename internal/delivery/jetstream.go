package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/jetstream"
	"github.com/ctlplne/freightctl/internal/store"
)

// One accepted file becomes one JetStream message, so the whole file is held
// in memory once. The receiver's max_payload may be smaller still.
const maxJetStreamFile = 8 << 20

var (
	jetstreamUser    = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,256}$`)
	jetstreamSubject = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,13}$`)
)

// JetStreamDestination names a TLS 1.3 NATS server by IP address, the
// certificate name to verify, a pinned CA bundle and a password reference.
// The password itself never enters the definition, review or receipt.
type JetStreamDestination struct {
	Address        string `json:"address"`
	ServerName     string `json:"server_name"`
	CAFile         string `json:"ca_reference"`
	CASHA256       string `json:"ca_sha256"`
	User           string `json:"user"`
	PasswordFile   string `json:"password_reference"`
	PasswordSHA256 string `json:"password_sha256"`
}

// JetStreamDefinition is the distinct schema5 profile. Subject is an exact
// prefix; each delivery publishes to Subject + "." + delivery id with the
// delivery id as Nats-Msg-Id, so the stream's duplicate window recognizes a
// repeated publish and the subject names exactly one delivery.
type JetStreamDefinition struct {
	Destination      JetStreamDestination            `json:"destination"`
	Stream           string                          `json:"stream"`
	Subject          string                          `json:"subject"`
	ReceiverContract store.JetStreamReceiverContract `json:"receiver_contract"`
}

func jetstreamReference(ref string) bool {
	return filepath.IsAbs(ref) && filepath.Clean(ref) == ref && len(ref) <= 1024 && strings.IndexFunc(ref, unicode.IsControl) < 0
}

func (j *JetStreamDefinition) Valid() bool {
	if j == nil {
		return false
	}
	dest := j.Destination
	c := j.ReceiverContract
	return secure.ValidHTTPSPeer(dest.Address, dest.ServerName) && jetstreamUser.MatchString(dest.User) &&
		jetstreamReference(dest.CAFile) && jetstreamReference(dest.PasswordFile) &&
		dispatchHashPattern.MatchString(dest.CASHA256) && dispatchHashPattern.MatchString(dest.PasswordSHA256) &&
		jetstream.ValidStream(j.Stream) && len(j.Subject) <= 200 && jetstreamSubject.MatchString(j.Subject) &&
		c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Acknowledgement == "jetstream-puback" &&
		c.Duplicates == "nats-msg-id-window" && c.Receipt == "stream-last-by-subject"
}

func jetstreamSubjectFor(d *store.Delivery, spec *Definition) string {
	return spec.JetStream.Subject + "." + d.ID
}

func jetstreamEffect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	j := spec.JetStream
	dest := j.Destination
	return &store.OutboundDispatchEffect{Protocol: "nats-jetstream", Address: dest.Address, User: dest.User, Filename: spec.Filename, FinalPath: jetstreamSubjectFor(d, spec),
		JetStream: &store.OutboundJetStreamEffect{Profile: "freightctl-jetstream-publish-v1", ServerName: dest.ServerName, CASHA256: dest.CASHA256, CAReferenceHash: secure.Digest([]byte(dest.CAFile)), PasswordReferenceHash: secure.Digest([]byte(dest.PasswordFile)), Stream: j.Stream, ReceiverContract: j.ReceiverContract}}
}

// jetstreamOutcome is what was observed: the stored sequence, and whether
// this attempt itself saw the publish acknowledgement (and whether the
// stream called it a duplicate). Reconciliation never claims either.
type jetstreamOutcome struct {
	Sequence  uint64
	Published bool
	Duplicate bool
	// NotAfter is when the server certificate the publishing connection saw
	// stops being valid: the warning Attention gives before deliveries fail
	// on it. Zero after a read-only reconciliation.
	NotAfter time.Time
}

func jetstreamReceipt(d *store.Delivery, spec *Definition, o jetstreamOutcome, reconciled bool) json.RawMessage {
	value := map[string]any{"code": "jetstream_stream_receipt_observed", "protocol": "nats-jetstream", "stream": spec.JetStream.Stream, "subject": jetstreamSubjectFor(d, spec), "message_id": d.ID, "sequence": o.Sequence, "size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "publish_acknowledged": o.Published && !reconciled, "duplicate_acknowledged": o.Duplicate && !reconciled, "readback_matched": true, "reconciled": reconciled, "business_acceptance": "unknown", "consumer_processing": "unknown"}
	if !o.NotAfter.IsZero() {
		value["receiver_certificate_not_after"] = o.NotAfter.UTC().Format(time.RFC3339)
	}
	result, _ := json.Marshal(value)
	return result
}

// historicalJetStreamOutcome recovers the observed facts from a stored
// receipt so the portable receipt can be recomputed and compared exactly.
func historicalJetStreamOutcome(raw json.RawMessage) (jetstreamOutcome, bool, error) {
	var h struct {
		Sequence  *uint64 `json:"sequence"`
		Published *bool   `json:"publish_acknowledged"`
		Duplicate *bool   `json:"duplicate_acknowledged"`
		Reconcile *bool   `json:"reconciled"`
		NotAfter  *string `json:"receiver_certificate_not_after"`
	}
	if json.Unmarshal(raw, &h) != nil || h.Sequence == nil || h.Published == nil || h.Duplicate == nil || h.Reconcile == nil {
		return jetstreamOutcome{}, false, store.ErrState
	}
	o := jetstreamOutcome{Sequence: *h.Sequence, Published: *h.Published, Duplicate: *h.Duplicate}
	if h.NotAfter != nil {
		notAfter, err := time.Parse(time.RFC3339, *h.NotAfter)
		if err != nil || !receiverNotAfterShape.MatchString(*h.NotAfter) {
			return jetstreamOutcome{}, false, store.ErrState
		}
		o.NotAfter = notAfter
	}
	return o, *h.Reconcile, nil
}

var (
	errJetStreamTrust      = errors.New("JetStream trust or credential reference changed")
	errJetStreamDifference = errors.New("stored JetStream message differs from the accepted file")
)

// dialJetStream reads the pinned CA and the password reference, checks both
// against their pinned digests, and connects. The password buffer is cleared
// once CONNECT has been sent.
func dialJetStream(ctx context.Context, spec *Definition) (*jetstream.Conn, error) {
	dest := spec.JetStream.Destination
	ca, err := secure.ReadPinnedCA(dest.CAFile, dest.CASHA256)
	if err != nil {
		return nil, errJetStreamTrust
	}
	password, err := secure.ReadSecret(dest.PasswordFile, 1024)
	if err != nil {
		return nil, errJetStreamTrust
	}
	defer password.Close()
	if !secure.EqualString(secure.Digest(password.Bytes), dest.PasswordSHA256) {
		return nil, errJetStreamTrust
	}
	return jetstream.Dial(ctx, jetstream.Destination{Address: dest.Address, ServerName: dest.ServerName, CAPEM: ca, User: dest.User, Password: password.Bytes})
}

func jetstreamHeaders(spec *Definition) map[string]string {
	return map[string]string{"Freightctl-Sha256": spec.Source.SHA256, "Freightctl-Size": strconv.FormatInt(spec.Source.Size, 10), "Freightctl-Filename": spec.Filename}
}

// matchStored is the exact read-back: the stored message on this delivery's
// subject must carry this delivery's message id and exactly the accepted bytes.
func matchStored(d *store.Delivery, spec *Definition, stored *jetstream.Stored, data []byte) error {
	if stored.Sequence < 1 || stored.Subject != jetstreamSubjectFor(d, spec) || stored.Headers["Nats-Msg-Id"] != d.ID ||
		stored.Headers["Freightctl-Sha256"] != spec.Source.SHA256 || int64(len(stored.Data)) != spec.Source.Size ||
		secure.Digest(stored.Data) != spec.Source.SHA256 || (data != nil && !bytes.Equal(stored.Data, data)) {
		return errJetStreamDifference
	}
	return nil
}

// workJetStream commits the publish intent before the HPUB leaves. Before
// that point every failure is retryable or blocked, because no byte has
// reached the receiver. After it, every failure is ambiguous and is resolved
// only by read-only reconciliation, never by an automatic resend.
func (s *Service) workJetStream(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	if spec.Source.Size > maxJetStreamFile {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("jetstream_file_exceeds_message_budget"))
	}
	data := make([]byte, spec.Source.Size)
	if _, err := io.ReadFull(source, data); err != nil {
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("source_read_failed"))
	}
	if secure.Digest(data) != spec.Source.SHA256 {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("source_changed_during_delivery"))
	}
	conn, err := dialJetStream(ctx, spec)
	switch {
	case errors.Is(err, errJetStreamTrust):
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("jetstream_trust_reference_changed"))
	case errors.Is(err, jetstream.ErrAuth):
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("jetstream_credentials_refused"))
	case err != nil:
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("jetstream_receiver_unavailable"))
	}
	defer conn.Close()
	if int64(len(data))+4096 > conn.MaxPayload() {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("jetstream_payload_exceeds_receiver_limit"))
	}
	// The subject names exactly this delivery. A stored message already
	// there means something else published it; never add a second one.
	if _, err = conn.LastBySubject(ctx, spec.JetStream.Stream, jetstreamSubjectFor(d, spec)); err == nil {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("jetstream_subject_occupied"))
	} else if !errors.Is(err, jetstream.ErrNotFound) {
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("jetstream_receipt_query_unavailable"))
	}
	d, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("jetstream_publish_intent_committed"))
	if err != nil {
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(code))
	}
	if err = check(); err != nil {
		return ambiguous("jetstream_publish_authority_unconfirmed")
	}
	ack, err := conn.Publish(ctx, jetstreamSubjectFor(d, spec), d.ID, spec.JetStream.Stream, jetstreamHeaders(spec), data)
	if err != nil {
		var refused *jetstream.AckError
		if errors.As(err, &refused) {
			return ambiguous("jetstream_publish_refused_by_stream")
		}
		return ambiguous("jetstream_publish_outcome_uncertain")
	}
	if ack.Stream != spec.JetStream.Stream || ack.Sequence < 1 {
		return ambiguous("jetstream_acknowledgement_unexpected")
	}
	stored, err := conn.LastBySubject(ctx, spec.JetStream.Stream, jetstreamSubjectFor(d, spec))
	if err != nil || stored.Sequence != ack.Sequence || matchStored(d, spec, stored, data) != nil {
		return ambiguous("jetstream_readback_uncertain")
	}
	return s.transition(ctx, scope, id, owner, fence, "succeeded", jetstreamReceipt(d, spec, jetstreamOutcome{Sequence: ack.Sequence, Published: true, Duplicate: ack.Duplicate, NotAfter: conn.PeerCertificateNotAfter()}, false))
}

// observeJetStream performs only the read-back query. No publish is
// reachable from here, including when the message is absent or differs.
func observeJetStream(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) (uint64, error) {
	if err := check(); err != nil {
		return 0, err
	}
	conn, err := dialJetStream(ctx, spec)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stored, err := conn.LastBySubject(ctx, spec.JetStream.Stream, jetstreamSubjectFor(d, spec))
	if err != nil {
		return 0, err
	}
	if err = matchStored(d, spec, stored, nil); err != nil {
		return 0, err
	}
	return stored.Sequence, nil
}
