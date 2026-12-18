package delivery

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"regexp"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/oftp"
	"github.com/ctlplne/freightctl/internal/store"
)

const oftp2Profile = "freightctl-oftp2-send-tls-v1"

// oftp2CompressedPayload is the receiver contract under which freightctl
// sends the accepted octets ZLIB-compressed in a CMS CompressedData
// envelope (SFIDCOMP 1, SFIDENV 1; RFC 5024 §6.4) and the receiver promises
// to decompress them to exactly those octets.
const oftp2CompressedPayload = "cms-zlib-decompressed-exact-octets"

func (d *OFTP2Definition) compressed() bool {
	return d.ReceiverContract.Payload == oftp2CompressedPayload
}

// signed reports whether the receiver contract names the certificate
// freightctl signs the file with (SFIDSEC 02, SFIDENV 1: CMS SignedData
// carrying the file, RFC 5024 §6.2).
func (d *OFTP2Definition) signed() bool { return d.ReceiverContract.SignedBy != "" }

// encrypted reports whether the receiver contract names the partner
// certificate each file is encrypted to (SFIDSEC 01 or 03, SFIDENV 1: CMS
// EnvelopedData, RFC 5024 §6.3), the outermost layer.
func (d *OFTP2Definition) encrypted() bool { return d.ReceiverContract.EncryptedTo != "" }

// destination is the station the virtual file is addressed to (SFIDDEST)
// and whose EERP proves it: the partner, or the station the partner
// routes it to as a clearing centre.
func (d *OFTP2Definition) destination() string {
	if d.ReceiverContract.RoutedDestination != "" {
		return d.ReceiverContract.RoutedDestination
	}
	return d.PartnerCode
}

// OFTP2Request is what an operator asks for: the partner station's pinned
// TLS endpoint and EERP certificate, both OFTP codes, this station's
// password by reference, the virtual file name and the cipher suite whose
// hash the signed EERP carries. The virtual file's date and time stamp are
// minted by freightctl when the delivery is created.
//
// The partner is authenticated by its pinned TLS identity and its code.
// Neither OFTP password is pinned in the definition: they are at most 8
// characters, and a stored digest of one could be guessed by anyone who can
// read the definition.
type OFTP2Request struct {
	Destination      secure.OFTPDestination      `json:"destination"`
	StationCode      string                      `json:"station_code"`
	StationPassword  string                      `json:"station_password_reference"`
	PartnerCode      string                      `json:"partner_code"`
	EERPCertificate  string                      `json:"eerp_certificate_reference"`
	EERPPin          string                      `json:"eerp_certificate_sha256"`
	Dataset          string                      `json:"dataset"`
	Description      string                      `json:"description"`
	CipherSuite      int                         `json:"cipher_suite"`
	ReceiverContract store.OFTP2ReceiverContract `json:"receiver_contract"`
	// Signed contract only: this station's file-signing certificate (DER,
	// its SHA-256 is the contract's signed_by_certificate_sha256) and its
	// PKCS#8 key, by reference.
	FileSigningCertificate string `json:"file_signing_certificate_reference,omitempty"`
	FileSigningKey         string `json:"file_signing_key_reference,omitempty"`
	// Encrypted contract only: the partner certificate (DER) files are
	// encrypted to, by reference; its SHA-256 is the contract's
	// encrypted_to_certificate_sha256.
	FileEncryptionCertificate string `json:"file_encryption_certificate_reference,omitempty"`
	// Secure authentication only: this station's authentication
	// certificate (DER, its SHA-256 is the contract's
	// authenticated_by_certificate_sha256) and PKCS#8 key, by reference.
	// They may be the file-signing identity.
	AuthenticationCertificate string `json:"authentication_certificate_reference,omitempty"`
	AuthenticationKey         string `json:"authentication_key_reference,omitempty"`
}

// OFTP2Definition is the distinct schema13 profile: one accepted file sent
// as one unstructured (U) virtual file to one partner station over TLS 1.3,
// asking for an end-to-end response (EERP) signed with the chosen suite.
// Date and Time are the virtual file's fixed identity, so every attempt
// offers the same virtual file and the partner's duplicate detection
// recognises a resend.
type OFTP2Definition struct {
	OFTP2Request
	Date string `json:"date"`
	Time string `json:"time"`
}

func validOFTP2Contract(c store.OFTP2ReceiverContract) bool {
	return c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Response == "signed-eerp" &&
		c.Duplicates == "virtual-file-identity" && (c.Payload == "unstructured-exact-octets" || c.Payload == oftp2CompressedPayload) &&
		// A signed file may also be compressed: signed first, then the
		// signed envelope compressed (RFC 5024 §6.1 order).
		(c.SignedBy == "" || dispatchHashPattern.MatchString(c.SignedBy)) &&
		// Text and record files travel without file services.
		(c.RecordFormat == "" && c.RecordLength == 0 || c.RecordFormat == "T" && c.RecordLength == 0 ||
			(c.RecordFormat == "F" || c.RecordFormat == "V") && c.RecordLength >= 1 && c.RecordLength <= 65535) &&
		(c.RecordFormat == "" || c.Payload == "unstructured-exact-octets" && c.SignedBy == "" && c.EncryptedTo == "")
}

func validOFTP2Description(s string) bool {
	if len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func (r *OFTP2Request) Valid() bool {
	return r != nil && r.Destination.Valid() && oftp.ValidString(r.StationCode, 25) && oftp.ValidString(r.PartnerCode, 25) &&
		r.StationCode != r.PartnerCode && secure.ValidAS2CertificateReference(r.StationPassword) &&
		secure.ValidAS2CertificateReference(r.EERPCertificate) && dispatchHashPattern.MatchString(r.EERPPin) &&
		r.StationPassword != r.EERPCertificate && r.StationPassword != r.Destination.CAFile && r.EERPCertificate != r.Destination.CAFile &&
		r.EERPPin != r.Destination.CASHA256 && oftp.ValidString(r.Dataset, 26) && validOFTP2Description(r.Description) &&
		secure.OFTPFileHash(r.CipherSuite) != nil && validOFTP2Contract(r.ReceiverContract) && r.validSigning() && r.validEncryption() && r.validAuthentication() &&
		(r.ReceiverContract.RoutedDestination == "" || oftp.ValidString(r.ReceiverContract.RoutedDestination, 25) &&
			r.ReceiverContract.RoutedDestination != r.StationCode && r.ReceiverContract.RoutedDestination != r.PartnerCode)
}

// validAuthentication: both references exactly when the contract names
// this station's authentication certificate, distinct from the password,
// CA, EERP and encryption references (equal to the signing identity is
// allowed), and a pin that is not the partner's or the CA's.
func (r *OFTP2Request) validAuthentication() bool {
	c := r.ReceiverContract
	if c.AuthenticatedBy == "" {
		return r.AuthenticationCertificate == "" && r.AuthenticationKey == ""
	}
	for _, ref := range []string{r.AuthenticationCertificate, r.AuthenticationKey} {
		if !secure.ValidAS2CertificateReference(ref) || ref == r.StationPassword || ref == r.Destination.CAFile || ref == r.EERPCertificate ||
			ref == r.FileEncryptionCertificate {
			return false
		}
	}
	return r.AuthenticationCertificate != r.AuthenticationKey && dispatchHashPattern.MatchString(c.AuthenticatedBy) &&
		c.AuthenticatedBy != r.EERPPin && c.AuthenticatedBy != r.Destination.CASHA256 && c.AuthenticatedBy != c.EncryptedTo
}

// validEncryption: the partner certificate reference exactly when the
// contract names its pin, distinct from this station's password, the CA
// and the signing identity (it may be the EERP certificate: one partner key
// may both sign EERPs and decrypt files), and an AES suite (04 or 06).
func (r *OFTP2Request) validEncryption() bool {
	c := r.ReceiverContract
	if c.EncryptedTo == "" {
		return r.FileEncryptionCertificate == ""
	}
	ref := r.FileEncryptionCertificate
	return secure.ValidAS2CertificateReference(ref) && dispatchHashPattern.MatchString(c.EncryptedTo) &&
		ref != r.StationPassword && ref != r.Destination.CAFile && ref != r.FileSigningCertificate && ref != r.FileSigningKey &&
		c.EncryptedTo != r.Destination.CASHA256 && c.EncryptedTo != c.SignedBy &&
		(r.CipherSuite == secure.OFTPSuiteAESSHA256 || r.CipherSuite == secure.OFTPSuiteAESSHA512)
}

// validSigning: both signing references exactly when the contract names a
// signer, distinct from every other reference, and a signer pin distinct
// from the other pins.
func (r *OFTP2Request) validSigning() bool {
	if r.ReceiverContract.SignedBy == "" {
		return r.FileSigningCertificate == "" && r.FileSigningKey == ""
	}
	refs := []string{r.StationPassword, r.EERPCertificate, r.Destination.CAFile, r.FileSigningCertificate, r.FileSigningKey}
	for i, ref := range refs[3:] {
		if !secure.ValidAS2CertificateReference(ref) {
			return false
		}
		for _, other := range refs[:3+i] {
			if ref == other {
				return false
			}
		}
	}
	return r.ReceiverContract.SignedBy != r.EERPPin && r.ReceiverContract.SignedBy != r.Destination.CASHA256
}

func (d *OFTP2Definition) Valid(source store.File) bool {
	if d == nil || !d.OFTP2Request.Valid() || source.Size < 0 {
		return false
	}
	// Fixed records: the accepted file is whole records.
	if c := d.ReceiverContract; c.RecordFormat == "F" && source.Size%c.RecordLength != 0 {
		return false
	}
	sfid := d.sfid(source, 0)
	_, err := sfid.Marshal()
	return err == nil && oftp2DatePattern.MatchString(d.Date) && oftp2TimePattern.MatchString(d.Time)
}

var (
	oftp2DatePattern = regexp.MustCompile(`^[0-9]{8}$`)
	oftp2TimePattern = regexp.MustCompile(`^[0-9]{10}$`)
)

// sfid is the start-file command every attempt sends. A compressed file
// announces its envelope's size and the original's (SFIDOSIZ).
func (d *OFTP2Definition) sfid(source store.File, envelope int64) *oftp.SFID {
	blocks := (source.Size + 1023) / 1024
	f := &oftp.SFID{Dataset: d.Dataset, Date: d.Date, Time: d.Time, Destination: d.destination(), Originator: d.StationCode,
		Format: 'U', FileSize: blocks, OriginalSize: blocks, CipherSuite: d.CipherSuite, SignedEERP: true, Description: d.Description}
	if c := d.ReceiverContract; c.RecordFormat != "" {
		f.Format, f.RecordLength = c.RecordFormat[0], c.RecordLength
		if c.RecordFormat == "V" {
			// The record data octets, without their 2-octet lengths.
			f.FileSize, f.OriginalSize = (envelope+1023)/1024, (envelope+1023)/1024
		}
	}
	if d.compressed() {
		f.FileSize, f.Compression, f.Envelope = (envelope+1023)/1024, 1, 1
	}
	if d.signed() {
		f.FileSize, f.Security, f.Envelope = (envelope+1023)/1024, 2, 1
	}
	if d.encrypted() {
		f.FileSize, f.Security, f.Envelope = (envelope+1023)/1024, f.Security|1, 1
	}
	return f
}

// mintOFTP2Identity fixes the virtual file's date and time stamp after the
// replay check: the database time to the second, and a random counter in
// the last four digits, as RFC 5024's HHMMSScccc allows.
func mintOFTP2Identity(definition *Definition, now time.Time) {
	if definition.OFTP2 == nil || definition.OFTP2.Date != "" {
		return
	}
	now = now.UTC()
	definition.OFTP2.Date = now.Format("20060102")
	definition.OFTP2.Time = now.Format("150405") + fmt.Sprintf("%04d", rand.IntN(10000))
}

func oftp2Effect(spec *Definition) *store.OutboundDispatchEffect {
	o := spec.OFTP2
	return &store.OutboundDispatchEffect{Protocol: "oftp2", Address: o.Destination.Address, Filename: spec.Filename,
		FinalPath: o.Dataset + "|" + o.Date + "|" + o.Time,
		OFTP2: &store.OutboundOFTP2Effect{Profile: oftp2Profile, ServerName: o.Destination.ServerName, CASHA256: o.Destination.CASHA256,
			StationCode: o.StationCode, PartnerCode: o.PartnerCode, PasswordReference: secure.Digest([]byte(o.StationPassword)),
			Dataset: o.Dataset, Date: o.Date, Time: o.Time, Description: o.Description, CipherSuite: o.CipherSuite,
			EERPPin: o.EERPPin, ReceiverContract: o.ReceiverContract}}
}

type oftp2Outcome struct {
	FileHash string `json:"file_hash"`
	EERP     string `json:"eerp_sha256"`
	Resent   bool   `json:"held_before_resend"`
	// Compressed contract: the envelope that travelled.
	EnvelopeSize   int64  `json:"compressed_size_bytes,omitempty"`
	EnvelopeSHA256 string `json:"compressed_sha256,omitempty"`
	// Signed contract: the signed envelope that travelled.
	SignedSize   int64  `json:"signed_size_bytes,omitempty"`
	SignedSHA256 string `json:"signed_sha256,omitempty"`
	// Encrypted contract: the sealed envelope that travelled.
	EncryptedSize   int64  `json:"encrypted_size_bytes,omitempty"`
	EncryptedSHA256 string `json:"encrypted_sha256,omitempty"`
	// When the partner's TLS certificate, as the session that carried the
	// file and brought the EERP back saw it, stops being valid (RFC 3339,
	// UTC, seconds): the warning Attention gives before deliveries fail on
	// it. None for an EERP read from a response kept earlier.
	ReceiverNotAfter string `json:"receiver_certificate_not_after,omitempty"`
}

// withReceiverNotAfter records the expiry of the certificate the session saw.
func (o oftp2Outcome) withReceiverNotAfter(notAfter time.Time) oftp2Outcome {
	o.ReceiverNotAfter = receiverNotAfterText(notAfter)
	return o
}

func oftp2Receipt(spec *Definition, o oftp2Outcome, reconciled bool) json.RawMessage {
	d := spec.OFTP2
	value := map[string]any{"code": "oftp2_eerp_verified", "protocol": "oftp2", "server_name": d.Destination.ServerName,
		"station_code": d.StationCode, "partner_code": d.PartnerCode, "dataset": d.Dataset, "date": d.Date, "time": d.Time,
		"cipher_suite": d.CipherSuite, "file_hash": o.FileHash, "eerp_sha256": o.EERP, "eerp_certificate_sha256": d.EERPPin,
		"size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "held_before_resend": o.Resent, "reconciled": reconciled,
		"business_acceptance": "unknown"}
	if o.ReceiverNotAfter != "" {
		value["receiver_certificate_not_after"] = o.ReceiverNotAfter
	}
	if d.encrypted() {
		// The transmitted file is the sealed envelope, whatever is inside.
		value["encrypted_size_bytes"], value["encrypted_sha256"] = o.EncryptedSize, o.EncryptedSHA256
		result, _ := json.Marshal(value)
		return result
	}
	if d.compressed() {
		value["compressed_size_bytes"], value["compressed_sha256"] = o.EnvelopeSize, o.EnvelopeSHA256
	}
	if d.signed() && !d.compressed() {
		value["signed_size_bytes"], value["signed_sha256"] = o.SignedSize, o.SignedSHA256
	}
	result, _ := json.Marshal(value)
	return result
}

func historicalOFTP2Outcome(raw json.RawMessage) (oftp2Outcome, bool, error) {
	var h struct {
		oftp2Outcome
		Reconciled *bool `json:"reconciled"`
	}
	if json.Unmarshal(raw, &h) != nil || h.Reconciled == nil || h.EERP == "" || h.FileHash == "" ||
		(h.ReceiverNotAfter != "" && !receiverNotAfterShape.MatchString(h.ReceiverNotAfter)) {
		return oftp2Outcome{}, false, store.ErrState
	}
	return h.oftp2Outcome, *h.Reconciled, nil
}

// ErrOFTP2Records means the accepted file is not records of the format
// the contract names, so nothing is sent.
var ErrOFTP2Records = errors.New("the accepted file is not records of the agreed OFTP2 format")

// oftp2Trust is what an attempt needs before anything leaves: this
// station's password and the partner's pinned EERP certificate. The TLS CA
// is checked when connecting.
type oftp2Trust struct {
	password *secure.Secret
	eerp     []byte
	fileHash []byte
	// Secure authentication: this station's key (closed with the trust)
	// and the authenticator built from it and the partner's EERP
	// certificate.
	authKey *secure.Secret
	auth    *secure.OFTPSessionAuth
	// Record files: the record data octets the file carries (measured
	// from custody before anything leaves).
	recordUnits int64
	// Compressed or signed contract: the envelope as it travels, rebuilt
	// from custody for each use (both are deterministic), its size and
	// its SHA-256.
	envelope       func(io.Reader) io.ReadCloser
	envelopeSize   int64
	envelopeSHA256 string
	signedFile     bool
	compressedFile bool
	encryptedFile  bool
}

// outcome is the receipt's view of what travelled.
func (t *oftp2Trust) outcome(eerp []byte, resent bool) oftp2Outcome {
	o := oftp2Outcome{FileHash: hex.EncodeToString(t.fileHash), EERP: secure.Digest(eerp), Resent: resent}
	switch {
	case t.encryptedFile:
		o.EncryptedSize, o.EncryptedSHA256 = t.envelopeSize, t.envelopeSHA256
	case t.envelope != nil && t.signedFile && !t.compressedFile:
		o.SignedSize, o.SignedSHA256 = t.envelopeSize, t.envelopeSHA256
	case t.envelope != nil:
		o.EnvelopeSize, o.EnvelopeSHA256 = t.envelopeSize, t.envelopeSHA256
	}
	return o
}

func (t *oftp2Trust) close() {
	if t.password != nil {
		t.password.Close()
	}
	if t.authKey != nil {
		t.authKey.Close()
	}
}

func loadOFTP2Trust(spec *Definition, source io.ReaderAt) (*oftp2Trust, error) {
	d := spec.OFTP2
	password, err := secure.ReadSecret(d.StationPassword, 64)
	if err != nil {
		return nil, secure.ErrOFTPTrust
	}
	p := bytes.TrimRight(password.Bytes, "\r\n")
	if len(p) < 1 || len(p) > 8 || !oftp.ValidString(string(p), 8) {
		password.Close()
		return nil, secure.ErrOFTPTrust
	}
	eerp, err := secure.ReadOFTPCertificate(d.EERPCertificate, d.EERPPin)
	if err != nil {
		password.Close()
		return nil, err
	}
	// The hash a signed EERP must carry: the suite's hash of exactly the
	// transmitted virtual file (RFC 5024 §5.3.13), read from custody before
	// the session: the accepted octets, or their compressed envelope.
	trust := &oftp2Trust{password: password, eerp: eerp}
	if d.ReceiverContract.AuthenticatedBy != "" {
		// Read now, so a changed file blocks before anything leaves.
		own, aerr := secure.ReadOFTPCertificate(d.AuthenticationCertificate, d.ReceiverContract.AuthenticatedBy)
		if aerr != nil {
			trust.close()
			return nil, aerr
		}
		if trust.authKey, aerr = secure.ReadSecret(d.AuthenticationKey, secure.MaxAS2PrivateKey); aerr != nil {
			trust.close()
			return nil, secure.ErrOFTPTrust
		}
		if trust.auth, aerr = secure.NewOFTPSessionAuth(own, trust.authKey, d.ReceiverContract.AuthenticatedBy, eerp, d.EERPPin, time.Now()); aerr != nil {
			trust.close()
			return nil, secure.ErrOFTPTrust
		}
	}
	h := secure.OFTPFileHash(d.CipherSuite)
	section := func() io.Reader { return io.NewSectionReader(source, 0, spec.Source.Size) }
	if c := d.ReceiverContract; c.RecordFormat == "F" || c.RecordFormat == "V" {
		// The EERP hashes the transmitted virtual file: for V the record
		// data alone, without the 2-octet lengths freightctl keeps.
		var data io.Writer
		if c.RecordFormat == "V" {
			data = h
		}
		_, units, rerr := oftp.MeasureRecords(section(), c.RecordFormat[0], c.RecordLength, data)
		if rerr != nil {
			trust.close()
			return nil, ErrOFTP2Records
		}
		trust.recordUnits = units
	}
	// A signed file: sign with this station's key; the certificate must be
	// the one the reviewed contract names. The signed envelope is
	// deterministic, so it can be rebuilt for every use.
	var signed *secure.CMSSignedLayout
	if d.signed() {
		certificate, cerr := secure.ReadOFTPCertificate(d.FileSigningCertificate, d.ReceiverContract.SignedBy)
		if cerr != nil {
			trust.close()
			return nil, cerr
		}
		key, kerr := secure.ReadSecret(d.FileSigningKey, secure.MaxAS2PrivateKey)
		if kerr != nil {
			trust.close()
			return nil, secure.ErrOFTPTrust
		}
		var lerr error
		signed, lerr = secure.PrepareCMSSigned(section(), spec.Source.Size, d.CipherSuite, certificate, key.Bytes, d.ReceiverContract.SignedBy, time.Now())
		key.Close()
		if lerr != nil {
			trust.close()
			return nil, lerr
		}
	}
	switch {
	case d.compressed() && signed != nil:
		// Signed, then compressed (RFC 5024 §6.1): CompressedData around
		// the SignedData around the file.
		layout, merr := secure.MeasureCMSCompressed(signed.Reader(section()))
		if merr != nil {
			trust.close()
			return nil, merr
		}
		trust.envelope = func(r io.Reader) io.ReadCloser { return secure.CMSCompressedReader(signed.Reader(r), layout) }
		trust.envelopeSize, trust.signedFile, trust.compressedFile = layout.Size, true, true
	case d.compressed():
		layout, merr := secure.MeasureCMSCompressed(section())
		if merr != nil {
			trust.close()
			return nil, merr
		}
		trust.envelope = func(r io.Reader) io.ReadCloser { return secure.CMSCompressedReader(r, layout) }
		trust.envelopeSize = layout.Size
	case signed != nil:
		trust.envelope = func(r io.Reader) io.ReadCloser { return io.NopCloser(signed.Reader(r)) }
		trust.envelopeSize, trust.signedFile = signed.Size, true
	}
	if trust.envelope != nil {
		envelope := trust.envelope(section())
		sum := secure.NewDigest()
		var n int64
		n, err = io.Copy(io.MultiWriter(h, sum), envelope)
		envelope.Close()
		if err == nil && n != trust.envelopeSize {
			err = secure.ErrOFTPTrust
		}
		trust.envelopeSHA256 = hex.EncodeToString(sum.Sum(nil))
	} else if d.ReceiverContract.RecordFormat != "V" {
		_, err = io.Copy(h, io.NewSectionReader(source, 0, spec.Source.Size))
	}
	if err != nil {
		trust.close()
		return nil, err
	}
	trust.fileHash = h.Sum(nil)
	return trust, nil
}

// oftp2Password is the password field of this station's SSID.
func (t *oftp2Trust) oftp2Password() []byte { return bytes.TrimRight(t.password.Bytes, "\r\n") }

// verifyEERP decides whether an EERP or NERP is the signed end-to-end
// response for exactly this virtual file and these octets.
type eerpVerdict int

const (
	eerpOther   eerpVerdict = iota // for another virtual file
	eerpValid                      // ours, signed by the pinned certificate over the right hash
	eerpInvalid                    // ours, but unsigned, signed by another key or over another hash
	nerpOurs                       // a negative response for ours
)

func verifyOFTP2Response(spec *Definition, trust *oftp2Trust, raw []byte, now time.Time) eerpVerdict {
	d := spec.OFTP2
	ours := func(dataset, date, clock, dest, orig string) bool {
		return dataset == d.Dataset && date == d.Date && clock == d.Time && dest == d.StationCode && orig == d.destination()
	}
	if raw[0] == oftp.CmdNERP {
		n, err := oftp.ParseNERP(raw)
		if err == nil && ours(n.Dataset, n.Date, n.Time, n.Destination, n.Originator) {
			return nerpOurs
		}
		return eerpOther
	}
	e, err := oftp.ParseEERP(raw)
	if err != nil {
		return eerpOther
	}
	if !ours(e.Dataset, e.Date, e.Time, e.Destination, e.Originator) {
		return eerpOther
	}
	content, err := e.SignedContent()
	if err != nil || len(e.Signature) == 0 || !bytes.Equal(e.Hash, trust.fileHash) ||
		secure.VerifyOFTPEERP(content, e.Signature, d.CipherSuite, trust.eerp, d.EERPPin, now) != nil {
		return eerpInvalid
	}
	return eerpValid
}

// guardedOFTP2Source rechecks delivery authority every MiB and at the end.
type guardedOFTP2Source struct {
	r     io.Reader
	check func() error
	since int64
}

func (g *guardedOFTP2Source) Read(p []byte) (int, error) {
	n, err := g.r.Read(p)
	g.since += int64(n)
	if g.since >= 1<<20 || errors.Is(err, io.EOF) {
		g.since = 0
		if cerr := g.check(); cerr != nil {
			return n, cerr
		}
	}
	return n, err
}

// oftp2Session is one call to the partner: offer the virtual file (or
// nothing), then collect end-to-end responses. A partner hands over the
// responses it owes per partner, oldest first, so a session may receive the
// responses for other deliveries too. Every response for this station from
// this partner is kept (keep) before freightctl acknowledges it with RTR,
// so acknowledging never loses one; accept also runs, before RTR, for our
// valid EERP. A response for another station or partner is never
// acknowledged: the session ends and the partner keeps it owed.
type oftp2Session struct {
	outcome *oftp.Outcome
	verdict eerpVerdict
	eerp    []byte
	err     error
	// notAfter is when the partner's presented TLS certificate expires.
	notAfter time.Time
}

// maxOFTP2ResponsesPerSession bounds how many responses one session keeps.
const maxOFTP2ResponsesPerSession = 64

func runOFTP2Session(ctx context.Context, spec *Definition, trust *oftp2Trust, source io.ReaderAt, check func() error, offer bool, resumeFrom int64,
	keep func(*store.OFTPOutboundResponse) error, accept func(raw []byte, notAfter time.Time) error) *oftp2Session {
	d := spec.OFTP2
	result := &oftp2Session{verdict: eerpOther}
	if err := check(); err != nil {
		result.err = err
		return result
	}
	conn, err := secure.DialOFTP(ctx, d.Destination)
	if err != nil {
		result.err = err
		return result
	}
	defer conn.Close()
	result.notAfter = secure.PeerCertificateNotAfter(conn)
	cfg := oftp.InitiatorConfig{OwnCode: d.StationCode, OwnPassword: trust.oftp2Password(), PartnerCode: d.PartnerCode,
		PartnerPassword: func([]byte) bool { return true }, BufferSize: 4096, Credit: 64, Timeout: 60 * time.Second,
		// Offer restart: a partner that agrees can continue a cut file
		// from the whole blocks it holds instead of receiving it again.
		Restart: true}
	if trust.auth != nil {
		cfg.Auth = trust.auth
	}
	var o *oftp.Offer
	if offer {
		var data io.Reader = io.NewSectionReader(source, 0, spec.Source.Size)
		units, announced := spec.Source.Size, trust.envelopeSize
		if trust.envelope != nil {
			envelope := trust.envelope(data)
			defer envelope.Close()
			data, units = envelope, trust.envelopeSize
		}
		if d.ReceiverContract.RecordFormat == "V" {
			// Variable records: the record data octets, measured from custody.
			units, announced = trust.recordUnits, trust.recordUnits
		}
		o = &oftp.Offer{SFID: d.sfid(spec.Source, announced), Units: units, Data: &guardedOFTP2Source{r: data, check: check},
			ResumeFrom: min(max(resumeFrom, 0), units)}
	}
	kept := 0
	result.outcome, result.err = oftp.Send(ctx, conn, cfg, o, func(ctx context.Context, raw []byte) (bool, error) {
		r := oftp2Response(spec, raw)
		if r == nil || kept == maxOFTP2ResponsesPerSession {
			return false, nil
		}
		kept++
		if err := keep(r); err != nil {
			return false, err
		}
		switch v := verifyOFTP2Response(spec, trust, raw, time.Now()); v {
		case eerpValid:
			if result.verdict != eerpValid {
				if err := accept(raw, result.notAfter); err != nil {
					return false, err
				}
				result.verdict, result.eerp = v, bytes.Clone(raw)
			}
		case eerpInvalid, nerpOurs:
			if result.verdict != eerpValid {
				result.verdict = v
			}
		}
		return true, nil
	})
	return result
}

// oftp2Response names the virtual file an EERP or NERP is for, when it is
// addressed to this station from this partner; nil otherwise.
func oftp2Response(spec *Definition, raw []byte) *store.OFTPOutboundResponse {
	d := spec.OFTP2
	r := &store.OFTPOutboundResponse{StationCode: d.StationCode, PartnerCode: d.PartnerCode, SHA256: secure.Digest(raw), Response: bytes.Clone(raw)}
	var dest, orig string
	switch raw[0] {
	case oftp.CmdEERP:
		e, err := oftp.ParseEERP(raw)
		if err != nil {
			return nil
		}
		r.Command, r.Dataset, r.Date, r.Time, dest, orig = "EERP", e.Dataset, e.Date, e.Time, e.Destination, e.Originator
	case oftp.CmdNERP:
		n, err := oftp.ParseNERP(raw)
		if err != nil {
			return nil
		}
		r.Command, r.Dataset, r.Date, r.Time, dest, orig = "NERP", n.Dataset, n.Date, n.Time, n.Destination, n.Originator
	default:
		return nil
	}
	if dest != d.StationCode || orig != d.destination() || !oftp2DatePattern.MatchString(r.Date) || !oftp.ValidString(r.Dataset, 26) {
		return nil
	}
	return r
}

// keepOFTP2Response stores one response, with its event, in its own
// transaction, committed before the partner gets RTR.
func (s *Service) keepOFTP2Response(ctx context.Context, scope store.Scope, deliveryID string) func(*store.OFTPOutboundResponse) error {
	return func(r *store.OFTPOutboundResponse) error {
		r.DeliveryID = deliveryID
		t, err := s.Custody.DB.Begin(ctx, scope)
		if err != nil {
			return err
		}
		defer t.Tx.Rollback(ctx)
		if err = t.SaveOFTPOutboundResponse(ctx, r); err != nil {
			return err
		}
		return t.Tx.Commit(ctx)
	}
}

// keptOFTP2Verdict checks the responses already kept for this virtual
// file, whichever session received them: a valid signed EERP among them
// proves the delivery without calling the partner again.
func (s *Service) keptOFTP2Verdict(ctx context.Context, scope store.Scope, spec *Definition, trust *oftp2Trust) (eerpVerdict, []byte, error) {
	d := spec.OFTP2
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return eerpOther, nil, err
	}
	defer t.Tx.Rollback(ctx)
	kept, err := t.OFTPOutboundResponses(ctx, d.StationCode, d.PartnerCode, d.Dataset, d.Date, d.Time, 64)
	if err != nil {
		return eerpOther, nil, err
	}
	verdict := eerpOther
	for _, r := range kept {
		switch v := verifyOFTP2Response(spec, trust, r.Response, time.Now()); v {
		case eerpValid:
			return v, r.Response, nil
		case eerpInvalid, nerpOurs:
			verdict = v
		}
	}
	return verdict, nil, nil
}

// oftp2Ambiguity names why a send that committed its intent is not proven.
func oftp2Ambiguity(r *oftp2Session) string {
	switch {
	case r.verdict == eerpInvalid:
		return "oftp2_eerp_invalid"
	case r.verdict == nerpOurs:
		return "oftp2_nerp_received"
	case errors.Is(r.err, secure.ErrOFTPTrust):
		return "oftp2_partner_identity_unverified"
	case r.outcome != nil && r.outcome.Refused != nil && r.outcome.Refused.Reason == oftp.FileDuplicate:
		return "oftp2_duplicate_virtual_file"
	case r.outcome != nil && r.outcome.Refused != nil:
		return "oftp2_file_refused"
	case r.outcome != nil && r.outcome.Failed != nil:
		return "oftp2_file_failed"
	case r.outcome != nil && r.outcome.Accepted:
		return "oftp2_eerp_pending"
	}
	return "oftp2_response_missing"
}

func oftp2Ambiguous(code string, r *oftp2Session) json.RawMessage {
	value := map[string]any{"code": code}
	if r.outcome != nil {
		if a := r.outcome.Refused; a != nil {
			value["sfna_reason"], value["retry"] = a.Reason, a.Retry
		}
		if a := r.outcome.Failed; a != nil {
			value["efna_reason"] = a.Reason
		}
		// How far into the virtual file this attempt got: where it
		// restarted plus what it sent.
		value["octets_sent"] = r.outcome.Restarted + r.outcome.Sent
		if r.outcome.Restarted > 0 {
			value["restarted_at"] = r.outcome.Restarted
		}
	}
	encoded, _ := json.Marshal(value)
	return encoded
}

// workOFTP2 checks trust before anything leaves: a changed password or
// certificate reference blocks the delivery with nothing sent. The send
// intent is committed before connecting. The partner holding the file
// (EFPA) is not success: only its signed EERP over the hash of exactly
// these octets is, recorded before freightctl acknowledges it. Anything
// else is ambiguous; reconciliation calls again.
func (s *Service) workOFTP2(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	trust, err := loadOFTP2Trust(spec, source)
	if errors.Is(err, secure.ErrOFTPTrust) {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("oftp2_trust_reference_changed"))
	} else if errors.Is(err, ErrOFTP2Records) {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("oftp2_records_invalid"))
	} else if err != nil {
		return nil, err
	}
	defer trust.close()
	if spec.OFTP2.encrypted() {
		// Sealed once, before any connection; every attempt sends it.
		sealed, prepared, perr := s.prepareOFTP2Envelope(ctx, scope, d, spec, trust, source, check)
		if errors.Is(perr, secure.ErrOFTPTrust) {
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("oftp2_trust_reference_changed"))
		} else if perr != nil {
			return s.transition(ctx, scope, id, owner, fence, "retry", observation("oftp2_encryption_preparation_unavailable"))
		}
		defer sealed.Close()
		if err = trust.seal(sealed, prepared, spec.OFTP2.CipherSuite); err != nil {
			return s.transition(ctx, scope, id, owner, fence, "retry", observation("oftp2_encryption_preparation_unavailable"))
		}
	}
	if _, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("oftp2_send_intent_committed")); err != nil {
		return nil, err
	}
	var succeeded *store.Delivery
	r := runOFTP2Session(ctx, spec, trust, source, check, true, 0, s.keepOFTP2Response(ctx, scope, id), func(raw []byte, notAfter time.Time) error {
		var err error
		succeeded, err = s.transition(ctx, scope, id, owner, fence, "succeeded",
			oftp2Receipt(spec, trust.outcome(raw, false).withReceiverNotAfter(notAfter), false))
		return err
	})
	if succeeded != nil {
		return succeeded, nil
	}
	if r.err != nil && !errors.Is(r.err, oftp.ErrSession) && !errors.Is(r.err, oftp.ErrResponseDeclined) && !errors.Is(r.err, secure.ErrOFTPTrust) {
		if cerr := check(); cerr != nil {
			return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation("oftp2_send_authority_unconfirmed"))
		}
	}
	return s.transition(ctx, scope, id, owner, fence, "ambiguous", oftp2Ambiguous(oftp2Ambiguity(r), r))
}

// observeOFTP2 first looks for the signed EERP among the responses
// already kept: the partner may have handed it over in another delivery's
// session. Otherwise it calls the partner again and offers the identical
// virtual file. The receiver contract promises duplicate detection by
// virtual file identity, so a partner that already holds it refuses it as
// a duplicate (SFNA 13) and nothing is delivered twice; one that does not
// receives it now. Either way only the partner's signed EERP for exactly
// these octets resolves the delivery, and it is kept before RTR, so a
// failed commit here still finds it next time.
func (s *Service) observeOFTP2(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, check func() error) (json.RawMessage, error) {
	_, source, err := s.Custody.Download(ctx, scope, d.FileID)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	trust, err := loadOFTP2Trust(spec, source)
	if err != nil {
		return nil, err
	}
	defer trust.close()
	if spec.OFTP2.encrypted() {
		// The envelope sealed before the first attempt: the only octets the
		// partner can hold, and what its EERP must hash.
		prepared, perr := s.oftp2Prepared(ctx, scope, d.ID)
		if perr != nil {
			return nil, perr
		}
		sealed, perr := s.openOFTP2Prepared(ctx, scope, d, spec, prepared)
		if perr != nil {
			return nil, perr
		}
		defer sealed.Close()
		if err = trust.seal(sealed, prepared, spec.OFTP2.CipherSuite); err != nil {
			return nil, err
		}
	}
	verdict, eerp, err := s.keptOFTP2Verdict(ctx, scope, spec, trust)
	if err != nil {
		return nil, err
	}
	if verdict == eerpValid {
		return oftp2Receipt(spec, trust.outcome(eerp, false), true), nil
	}
	// A cut earlier attempt may be continued where the partner holds it.
	var earlier struct {
		Code string `json:"code"`
		Sent int64  `json:"octets_sent"`
	}
	_ = json.Unmarshal(d.Observation, &earlier)
	resume := int64(0)
	if earlier.Code == "oftp2_response_missing" {
		resume = earlier.Sent
	}
	r := runOFTP2Session(ctx, spec, trust, source, check, true, resume, s.keepOFTP2Response(ctx, scope, d.ID), func([]byte, time.Time) error { return nil })
	if r.verdict != eerpValid {
		if r.verdict == eerpOther {
			r.verdict = verdict
		}
		if r.err == nil {
			r.err = fmt.Errorf("%w: %s", store.ErrState, oftp2Ambiguity(r))
		}
		return nil, r.err
	}
	resent := r.outcome != nil && r.outcome.Refused != nil && r.outcome.Refused.Reason == oftp.FileDuplicate
	return oftp2Receipt(spec, trust.outcome(r.eerp, resent).withReceiverNotAfter(r.notAfter), true), nil
}
