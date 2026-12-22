package ftpsd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/mail"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// AS3Route turns one FTPS folder into an AS3 (RFC 4823) receiving point for
// one trading partner. The partner uploads each message directly into
// Directory. freightctl verifies it while the upload is closing, before
// anything is stored: the message must be encrypted to our pinned recipient
// certificate and signed by the partner's pinned certificate. Only then is
// the file filed with its verification record and, if asked for, our signed
// receipt (MDN) in Directory/as3-<hash>/, where the partner fetches it.
// Key and certificate values never appear here: only protected references
// and SHA-256 pins.
type AS3Route struct {
	Name                           string                    `json:"name"`
	Directory                      string                    `json:"directory"`
	Sender                         string                    `json:"sender"`
	Recipient                      string                    `json:"recipient"`
	SenderCertificate              string                    `json:"sender_certificate_reference"`
	SenderCertificateSHA256        string                    `json:"sender_certificate_sha256"`
	RecipientCertificate           string                    `json:"recipient_certificate_reference"`
	RecipientCertificateSHA256     string                    `json:"recipient_certificate_sha256"`
	RecipientKey                   string                    `json:"recipient_key_reference"`
	ReceiptSignerCertificate       string                    `json:"receipt_signer_certificate_reference"`
	ReceiptSignerCertificateSHA256 string                    `json:"receipt_signer_certificate_sha256"`
	ReceiptSignerKey               string                    `json:"receipt_signer_key_reference"`
	EnvelopeProfile                secure.AS2EnvelopeProfile `json:"envelope_profile,omitempty"`
}

// AS3Config is the serve-ftps configuration file.
type AS3Config struct {
	Schema int        `json:"schema_version"`
	Routes []AS3Route `json:"as3_routes"`
}

const (
	AS3Profile     = "as3-ftps-smime-signed-mdn-sha256-v1"
	AS3RecordName  = "as3-receipt.json"
	AS3MDNName     = "as3-mdn.mime"
	as3PayloadName = "as3-payload.bin"
	// maxAS3Message bounds the memory one AS3 upload may hold: the largest
	// envelope freightctl opens plus room for headers. as3Memory bounds
	// what all of them hold together.
	maxAS3Message   = secure.MaxAS2Envelope + 64<<10
	as3FolderPrefix = "as3-"
)

var (
	as3RouteName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	as3FileName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	messageID    = regexp.MustCompile(`^<[^<>\s]{1,994}>$`)
	// Disposition-notification-to is an ftp URL (RFC 4823 section 7.3). The
	// receipt is fetched by the partner, so the URL is checked and recorded,
	// never dialed.
	ftpURL = regexp.MustCompile(`^ftps?://[!-~]{1,500}$`)
)

func hexPin(v string) bool { return len(v) == 64 && strings.Trim(v, "0123456789abcdef") == "" }

func (r *AS3Route) valid() bool {
	dir, err := vpath.Canonical(r.Directory)
	if !as3RouteName.MatchString(r.Name) || err != nil || dir != r.Directory || dir == "/" || vpath.ControlPath(dir) || len(dir) > 512 ||
		!as2.ValidAS3Name(r.Sender) || !as2.ValidAS3Name(r.Recipient) || !r.EnvelopeProfile.Valid() {
		return false
	}
	for _, ref := range []string{r.SenderCertificate, r.RecipientCertificate, r.RecipientKey, r.ReceiptSignerCertificate, r.ReceiptSignerKey} {
		if !secure.ValidAS2CertificateReference(ref) {
			return false
		}
	}
	return hexPin(r.SenderCertificateSHA256) && hexPin(r.RecipientCertificateSHA256) && hexPin(r.ReceiptSignerCertificateSHA256)
}

// ValidAS3Routes checks names and folders: each route owns its folder, and
// no route folder may contain another.
func ValidAS3Routes(routes []AS3Route) bool {
	if len(routes) > 64 {
		return false
	}
	names := map[string]bool{}
	for i := range routes {
		if !routes[i].valid() || names[routes[i].Name] {
			return false
		}
		names[routes[i].Name] = true
		for j := range i {
			if vpath.Within(routes[i].Directory, routes[j].Directory) || vpath.Within(routes[j].Directory, routes[i].Directory) {
				return false
			}
		}
	}
	return true
}

// LoadAS3Config decodes a configuration with no unknown fields.
func LoadAS3Config(r io.Reader) ([]AS3Route, error) {
	d := json.NewDecoder(io.LimitReader(r, 256<<10))
	d.DisallowUnknownFields()
	var c AS3Config
	if d.Decode(&c) != nil || d.More() || c.Schema != 1 || len(c.Routes) < 1 || !ValidAS3Routes(c.Routes) {
		return nil, errSession
	}
	return c.Routes, nil
}

func (r *AS3Route) smimeType() string {
	if r.EnvelopeProfile == secure.AS2EnvelopeAES256CBC {
		return "enveloped-data"
	}
	return "authenveloped-data"
}

// as3Refusal is the reply a partner sees. A permanent refusal is 550; a
// temporary one is 451, so the partner's system retries.
type as3Refusal struct {
	reason    string
	temporary bool
}

func (e *as3Refusal) Error() string {
	if e.temporary {
		return "AS3 message not accepted yet, retry later (" + e.reason + ")"
	}
	return "AS3 message refused (" + e.reason + ")"
}

// FTPReplyCode answers 451 for a temporary refusal, so the partner's
// system retries, and 550 for a message that will never be accepted.
func (e *as3Refusal) FTPReplyCode() int {
	if e.temporary {
		return 451
	}
	return 550
}

func refuseAS3(reason string) error { return &as3Refusal{reason: reason} }
func retryAS3(reason string) error  { return &as3Refusal{reason: reason, temporary: true} }

// AS3RefusalReason reports the reason code of an AS3 refusal, or "".
func AS3RefusalReason(err error) string {
	var r *as3Refusal
	if errors.As(err, &r) {
		return r.reason
	}
	return ""
}

type as3Record struct {
	Schema              int    `json:"schema_version"`
	Profile             string `json:"profile"`
	Route               string `json:"route"`
	MessageID           string `json:"message_id"`
	Sender              string `json:"as3_from"`
	Recipient           string `json:"as3_to"`
	ReceiptURL          string `json:"disposition_notification_to,omitempty"`
	EnvelopeProfile     string `json:"envelope_profile"`
	EnvelopeSHA256      string `json:"envelope_sha256"`
	SignedEntitySHA256  string `json:"signed_entity_sha256"`
	SignerSHA256        string `json:"signer_certificate_sha256"`
	RecipientSHA256     string `json:"recipient_certificate_sha256"`
	PayloadName         string `json:"payload_name"`
	PayloadBytes        int64  `json:"payload_size_bytes"`
	PayloadSHA256       string `json:"payload_sha256"`
	ReceiptRequested    bool   `json:"receipt_requested"`
	ReceiptSHA256       string `json:"receipt_sha256,omitempty"`
	ReceiptSignerSHA256 string `json:"receipt_signer_certificate_sha256,omitempty"`
	ReceiptTransmission string `json:"receipt_transmission"`
	BusinessAcceptance  string `json:"business_acceptance"`
}

type as3File struct {
	name string
	data []byte
}

type as3Message struct {
	id       string
	identity string
	files    []as3File
}

func oneHeader(h mail.Header, key string) (string, bool) {
	v := h[key]
	if len(v) != 1 {
		return "", false
	}
	return strings.TrimSpace(v[0]), true
}

func readMaterial(refs ...string) ([]*secure.Secret, bool) {
	out := make([]*secure.Secret, 0, len(refs))
	for _, ref := range refs {
		s, err := secure.ReadSecret(ref, max(secure.MaxAS2Certificate, secure.MaxAS2PrivateKey))
		if err != nil {
			for _, o := range out {
				o.Close()
			}
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// parseAS3 authenticates one AS3 message and returns the files to store, in
// order: the payload, the verification record and (when the partner asked
// for one) the signed MDN. It reads nothing but the message and the pinned
// material, so a resend of the same message rebuilds identical files.
func parseAS3(raw []byte, r *AS3Route, maxFile int64, now time.Time) (*as3Message, error) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, refuseAS3("as3_malformed")
	}
	id, ok := oneHeader(m.Header, "Message-Id")
	if !ok || !messageID.MatchString(id) {
		return nil, refuseAS3("as3_message_id")
	}
	if _, ok := as2.MessageIDIdentity(id); !ok {
		return nil, refuseAS3("as3_message_id")
	}
	// AS3 names are compared exactly (RFC 4823 section 5.1).
	if from, ok := oneHeader(m.Header, "As3-From"); !ok || from != r.Sender {
		return nil, refuseAS3("as3_sender")
	}
	if to, ok := oneHeader(m.Header, "As3-To"); !ok || to != r.Recipient {
		return nil, refuseAS3("as3_recipient")
	}
	if v := m.Header["As3-Version"]; len(v) > 1 || (len(v) == 1 && strings.TrimSpace(v[0]) != "1.0" && strings.TrimSpace(v[0]) != "1.1") {
		return nil, refuseAS3("as3_version")
	}
	dateText, ok := oneHeader(m.Header, "Date")
	date, err := mail.ParseDate(dateText)
	if !ok || err != nil {
		return nil, refuseAS3("as3_date")
	}
	// A receipt is only ever the one form freightctl signs: pkcs7-signature
	// over SHA-256. Unsigned, SHA-1 and MD5 receipts are refused, not ignored.
	requested, receiptURL := false, ""
	options, hasOptions := m.Header["Disposition-Notification-Options"]
	to, hasTo := m.Header["Disposition-Notification-To"]
	switch {
	case hasOptions || hasTo:
		if len(options) != 1 || len(to) != 1 || !as2.SignedReceiptRequested(strings.TrimSpace(options[0])) || !ftpURL.MatchString(strings.TrimSpace(to[0])) {
			return nil, refuseAS3("as3_receipt_request")
		}
		requested, receiptURL = true, strings.TrimSpace(to[0])
	}
	contentType, ok := oneHeader(m.Header, "Content-Type")
	if !ok {
		return nil, refuseAS3("as3_format")
	}
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || (media != "application/pkcs7-mime" && media != "application/x-pkcs7-mime") || !strings.EqualFold(params["smime-type"], r.smimeType()) {
		return nil, refuseAS3("as3_format")
	}
	// RFC 4823 section 6.3.2: the body is binary; a transfer encoding, if
	// present at all, may only say so.
	if v := m.Header["Content-Transfer-Encoding"]; len(v) > 1 || (len(v) == 1 && !strings.EqualFold(strings.TrimSpace(v[0]), "binary") && !strings.EqualFold(strings.TrimSpace(v[0]), "8bit")) {
		return nil, refuseAS3("as3_format")
	}
	envelope, err := io.ReadAll(io.LimitReader(m.Body, secure.MaxAS2Envelope+1))
	if err != nil || len(envelope) == 0 || len(envelope) > secure.MaxAS2Envelope {
		return nil, refuseAS3("as3_format")
	}
	material, ok := readMaterial(r.SenderCertificate, r.RecipientCertificate, r.RecipientKey)
	if !ok {
		return nil, retryAS3("as3_material_unavailable")
	}
	sender, recipient, key := material[0], material[1], material[2]
	defer sender.Close()
	defer recipient.Close()
	defer key.Close()
	request := as2.MessageRequest{Schema: 1, RecipientPin: r.RecipientCertificateSHA256, SignerPin: r.SenderCertificateSHA256, EnvelopeProfile: r.EnvelopeProfile}
	entity, observed, err := as2.OpenEncryptedMessage(request, envelope, recipient.Bytes, key.Bytes, sender.Bytes, now)
	if err != nil {
		return nil, refuseAS3("as3_security")
	}
	defer entity.Close()
	payload, name, err := as2.DecodeFilePart(entity.Bytes, maxFile)
	switch {
	case errors.Is(err, as2.ErrFilePartTooBig):
		return nil, refuseAS3("as3_file_too_big")
	case err != nil:
		return nil, refuseAS3("as3_payload")
	}
	if !as3FileName.MatchString(name) || name == AS3RecordName || name == AS3MDNName || name == "ready.json" {
		name = as3PayloadName
	}
	identity := secure.Digest([]byte(r.Name + "\n" + id))
	record := as3Record{Schema: 1, Profile: AS3Profile, Route: r.Name, MessageID: id, Sender: r.Sender, Recipient: r.Recipient, ReceiptURL: receiptURL,
		EnvelopeProfile: observed.Profile, EnvelopeSHA256: observed.EnvelopeSHA, SignedEntitySHA256: observed.EntitySHA,
		SignerSHA256: observed.SignerPin, RecipientSHA256: observed.RecipientPin, PayloadName: name,
		PayloadBytes: int64(len(payload)), PayloadSHA256: secure.Digest(payload), ReceiptRequested: requested,
		ReceiptTransmission: "fetched by the partner from the route folder", BusinessAcceptance: "unknown"}
	if !requested {
		record.ReceiptTransmission = "not requested"
	}
	files := []as3File{{name: name, data: payload}}
	if requested {
		signer, ok := readMaterial(r.ReceiptSignerCertificate, r.ReceiptSignerKey)
		if !ok {
			return nil, retryAS3("as3_material_unavailable")
		}
		defer signer[0].Close()
		defer signer[1].Close()
		expect := as2.ExpectedMDN{Schema: 1, OriginalMessageID: id, FinalRecipient: r.Recipient, ContentMIC: observed.EntitySHA, SignerPin: r.ReceiptSignerCertificateSHA256}
		ct, body, err := as2.SignAS3MDN(expect, identity, signer[0].Bytes, signer[1].Bytes, now)
		if err != nil {
			return nil, retryAS3("as3_material_unavailable")
		}
		mdn := as3MDN(r, identity, date, ct, body)
		record.ReceiptSHA256, record.ReceiptSignerSHA256 = secure.Digest(mdn), r.ReceiptSignerCertificateSHA256
		encoded, _ := json.Marshal(record)
		files = append(files, as3File{name: AS3RecordName, data: encoded}, as3File{name: AS3MDNName, data: mdn})
	} else {
		encoded, _ := json.Marshal(record)
		files = append(files, as3File{name: AS3RecordName, data: encoded})
	}
	return &as3Message{id: id, identity: identity, files: files}, nil
}

// as3MDN is the receipt as an AS3 message (RFC 4823 sections 5.1 and 7.4):
// AS3 names reversed, a Message-ID and Date derived from the acknowledged
// message (so a resend rebuilds the same bytes), then the signed report.
func as3MDN(r *AS3Route, identity string, date time.Time, contentType string, body []byte) []byte {
	var b bytes.Buffer
	b.WriteString("AS3-From: " + r.Recipient + "\r\nAS3-To: " + r.Sender + "\r\nAS3-Version: 1.0\r\nMessage-ID: <mdn-" + identity[:40] +
		"@freightctl.as3>\r\nDate: " + date.UTC().Format(time.RFC1123Z) + "\r\nSubject: AS3 receipt\r\nMIME-Version: 1.0\r\nContent-Type: " +
		contentType + "\r\n\r\n")
	b.Write(body)
	return b.Bytes()
}

// as3View is one route as a session sees it: custody resolves session
// paths under the credential's root, so the route folder is translated into
// that view once, at login.
type as3View struct {
	route *AS3Route
	dir   string
}

// sessionAS3 maps the routes into a session rooted at root. A session whose
// root lies inside a route folder may write nothing at all.
func sessionAS3(routes []AS3Route, root string) ([]as3View, bool) {
	var views []as3View
	for i := range routes {
		dir := routes[i].Directory
		switch {
		case vpath.Within(root, dir):
			if root != "/" {
				dir = "/" + strings.TrimPrefix(strings.TrimPrefix(dir, root), "/")
			}
			views = append(views, as3View{route: &routes[i], dir: path.Clean(dir)})
		case vpath.Within(dir, root):
			return nil, true
		}
	}
	return views, false
}

// as3Route returns the route whose folder is the upload's parent.
func (f *filesystem) as3Route(name string) *as3View {
	canonical, err := vpath.Canonical(name)
	if err != nil || f.as3Inside {
		return nil
	}
	for i := range f.as3 {
		if canonical != f.as3[i].dir && path.Dir(canonical) == f.as3[i].dir {
			return &f.as3[i]
		}
	}
	return nil
}

// as3Protected reports whether a name is inside an AS3 route folder. Only
// verified AS3 uploads may write there: no other file, so a partner cannot
// place a record or receipt beside real ones.
func (f *filesystem) as3Protected(name string) bool {
	canonical, err := vpath.Canonical(name)
	if err != nil || f.as3Inside {
		return true
	}
	for _, v := range f.as3 {
		if canonical != v.dir && vpath.Within(v.dir, canonical) {
			return true
		}
	}
	return false
}

// as3Owned is a route folder or anything inside it: no path command may
// create, rename or remove it through FTPS.
func (f *filesystem) as3Owned(name string) bool {
	canonical, err := vpath.Canonical(name)
	if err != nil || f.as3Inside {
		return true
	}
	for _, v := range f.as3 {
		if vpath.Within(v.dir, canonical) {
			return true
		}
	}
	return false
}

// storeAS3 files each output, then ready.json. Keys derive from the route
// and Message-ID, so a resend of the same message replays the same
// revisions and a different message reusing the Message-ID conflicts.
func (s *Server) storeAS3(ctx context.Context, scope store.Scope, dir string, m *as3Message) error {
	folder := path.Join(dir, as3FolderPrefix+m.identity[:24])
	key := func(part string) string { return "as3:" + secure.Digest([]byte(m.identity+"\n"+part)) }
	if _, err := s.custody.PathCommand(ctx, scope, key("folder"), store.PathCommand{Operation: "mkdir", Path: folder}); err != nil {
		return as3StoreRefusal(err)
	}
	type file struct {
		Name   string `json:"name"`
		Size   int64  `json:"size_bytes"`
		SHA256 string `json:"sha256"`
	}
	manifest := struct {
		Schema int    `json:"schema_version"`
		Batch  string `json:"batch_id"`
		Files  []file `json:"files"`
	}{Schema: 1, Batch: path.Base(folder)}
	for i, f := range m.files {
		digest := secure.Digest(f.data)
		if _, _, err := s.custody.AcceptAt(ctx, scope, key(strconv.Itoa(i)), int64(len(f.data)), digest, bytes.NewReader(f.data),
			custody.UploadTarget{Path: folder + "/" + f.name}); err != nil {
			return as3StoreRefusal(err)
		}
		manifest.Files = append(manifest.Files, file{Name: f.name, Size: int64(len(f.data)), SHA256: digest})
	}
	body, _ := json.Marshal(manifest)
	if _, _, err := s.custody.AcceptAt(ctx, scope, key("ready"), int64(len(body)), secure.Digest(body), bytes.NewReader(body),
		custody.UploadTarget{Path: folder + "/ready.json"}); err != nil {
		return as3StoreRefusal(err)
	}
	return nil
}

func as3StoreRefusal(err error) error {
	switch {
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrExists):
		return refuseAS3("as3_message_id_conflict")
	case errors.Is(err, store.ErrUnauthorized), errors.Is(err, store.ErrForbidden):
		return refuseAS3("as3_not_authorized")
	case errors.Is(err, custody.ErrInput):
		return refuseAS3("as3_file_too_big")
	default:
		return retryAS3("as3_acceptance_unavailable")
	}
}

// as3Upload holds one AS3 message while it arrives. Writes must be in
// order from byte zero, and the total is bounded.
type as3Upload struct {
	view *as3View
	data []byte
	held *admission.Held
}

func (u *as3Upload) WriteAt(p []byte, offset int64) (int, error) {
	if offset != int64(len(u.data)) {
		return 0, errSession
	}
	if len(u.data)+len(p) > maxAS3Message {
		return 0, refuseAS3("as3_message_too_big")
	}
	if u.held.Take(len(p)) != nil {
		return 0, errUploadsFull
	}
	u.data = append(u.data, p...)
	return len(p), nil
}
