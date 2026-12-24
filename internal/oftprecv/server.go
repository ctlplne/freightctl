// Package oftprecv receives ODETTE FTP 2.0 virtual files from one trading
// partner's station (P-OFTP2-RECEIVE).
//
// It is the goods-in dock for one supplier: the partner's station calls
// in over TLS, says who it is (SSID code and password), and hands over
// virtual files one at a time. Each file is checked against the delivery
// note (SFID), streamed into custody and accepted durably before the
// station hears "received in good order" (EFPA). When the partner hands
// over the turn, the dock sends back the end-to-end responses (EERP) it
// owes, signed with freightctl's pinned key when the partner asked for a
// signed one, and records each once the partner acknowledges it (RTR).
//
// Refusals use the protocol's own answers: a file this station will not
// take is refused before any octet travels (SFNA, with "retry" only for
// temporary problems); a file whose counts do not match after it arrived
// is refused at its end (EFNA). A problem that leaves the outcome unknown
// ends the session (ESID) without "received", so the partner sends the
// file again later and the delivery note makes that safe.
package oftprecv

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/oftp"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

var ErrConfiguration = errors.New("invalid protected OFTP2 receive configuration")

// Config is one partner agreement: this station's identity, the one
// partner station allowed to call, where its files are published and which
// key signs end-to-end responses. Secrets are references, never values;
// the partner's password is pinned by its SHA-256.
type Config struct {
	Schema          int    `json:"schema_version"`
	StationCode     string `json:"station_code"`
	StationPassword string `json:"station_password_reference"`
	PartnerCode     string `json:"partner_code"`
	PartnerPassword string `json:"partner_password_sha256"`
	Directory       string `json:"directory"`
	EERPCert        string `json:"eerp_certificate_reference"`
	EERPKey         string `json:"eerp_key_reference"`
	EERPPin         string `json:"eerp_certificate_sha256"`
	BufferSize      int    `json:"buffer_size,omitempty"`
	Credit          int    `json:"credit,omitempty"`
	MaxConcurrent   int    `json:"max_concurrent,omitempty"`
	// Optional: the partner's file-signing certificate (DER, pinned by
	// SHA-256). Without it signed virtual files are refused.
	PartnerSigningCert string `json:"partner_signing_certificate_reference,omitempty"`
	PartnerSigningPin  string `json:"partner_signing_certificate_sha256,omitempty"`
	// AcceptEncrypted accepts files encrypted to this station's
	// certificate (the EERP certificate, which must then allow key
	// encipherment), decrypted with its key as they arrive.
	AcceptEncrypted bool `json:"accept_encrypted_files,omitempty"`
	// Restart offers to continue an interrupted unstructured or text file
	// from the whole 1K blocks already held (SSIDREST Y).
	Restart bool `json:"restart,omitempty"`
	// SecureAuthentication requires OFTP2 secure authentication (SSIDAUTH
	// Y, RFC 5024 §4.2.4) on every session: this station answers the
	// partner's challenge with its EERP key (the EERP certificate must
	// allow key encipherment), and challenges the partner with its pinned
	// signing certificate, which is then required.
	SecureAuthentication bool `json:"secure_authentication,omitempty"`
	// RoutedOriginators lists the stations whose files the partner may
	// route to this station as a clearing centre (SFIDORIG differs from
	// the partner's SSID code); their EERPs go back through the partner.
	RoutedOriginators []string `json:"routed_originators,omitempty"`
	// Partners, instead of the single partner above, serves several partner
	// stations on this listener (at most 32), each with its own code,
	// password, folder, signing certificate and authentication: the SSID
	// code picks the partner, and its files and responses stay its own.
	// The top-level partner fields are then empty.
	Partners []Partner `json:"partners,omitempty"`
}

// Partner is one partner station of a listener that serves several.
type Partner struct {
	Code                 string `json:"partner_code"`
	Password             string `json:"partner_password_sha256"`
	Directory            string `json:"directory"`
	SigningCert          string `json:"partner_signing_certificate_reference,omitempty"`
	SigningPin           string `json:"partner_signing_certificate_sha256,omitempty"`
	SecureAuthentication bool   `json:"secure_authentication,omitempty"`
	// RoutedOriginators: stations this partner routes files from (clearing
	// centre); at most 64.
	RoutedOriginators []string `json:"routed_originators,omitempty"`
}

// MaxPartners bounds the partners one listener serves.
const MaxPartners = 32

// partners returns the configured partners: the list, or the single
// partner of the top-level fields.
func (c Config) partners() []Partner {
	if len(c.Partners) > 0 {
		return c.Partners
	}
	return []Partner{{Code: c.PartnerCode, Password: c.PartnerPassword, Directory: c.Directory, SigningCert: c.PartnerSigningCert,
		SigningPin: c.PartnerSigningPin, SecureAuthentication: c.SecureAuthentication, RoutedOriginators: c.RoutedOriginators}}
}

type Server struct {
	custody   *custody.Service
	scope     store.Scope
	actor     string
	authority int64
	cfg       Config
	partners  []Partner
	door      *admission.Door // calls at once; a quarter at most from one address
	now       func() time.Time
	// Timeout bounds each wait for the partner (RFC 5024 suggests minutes
	// for the inactivity timer; the default is two).
	Timeout time.Duration
	// SignIn is how long a caller may take to say who it is and give its
	// password, so that a silent one does not keep a place for minutes.
	SignIn time.Duration
}

var (
	pinPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	codePattern = regexp.MustCompile(`^[A-Z0-9/.&()-]{1,25}$`)
)

func New(ctx context.Context, service *custody.Service, scope store.Scope, cfg Config) (*Server, error) {
	if cfg.Schema != 1 || !codePattern.MatchString(cfg.StationCode) || !pinPattern.MatchString(cfg.EERPPin) ||
		cfg.BufferSize != 0 && (cfg.BufferSize < oftp.MinExchangeBuffer || cfg.BufferSize > oftp.MaxExchangeBuffer) ||
		cfg.Credit < 0 || cfg.Credit > 999 || cfg.MaxConcurrent < 0 || cfg.MaxConcurrent > 1024 ||
		service == nil || service.DB == nil || service.Disk == nil || service.MaxFile < 1 || len(cfg.Partners) > MaxPartners ||
		len(cfg.Partners) > 0 && (cfg.PartnerCode != "" || cfg.PartnerPassword != "" || cfg.Directory != "" || cfg.PartnerSigningCert != "" ||
			cfg.PartnerSigningPin != "" || cfg.SecureAuthentication || len(cfg.RoutedOriginators) > 0) {
		return nil, ErrConfiguration
	}
	refs := []string{cfg.StationPassword, cfg.EERPCert, cfg.EERPKey}
	codes, folders := map[string]bool{}, map[string]bool{}
	for _, p := range cfg.partners() {
		directory, err := vpath.Canonical(p.Directory)
		if err != nil || directory != p.Directory || directory == "/" || len(directory) > 768 || vpath.ControlPath(directory) ||
			!codePattern.MatchString(p.Code) || p.Code == cfg.StationCode || codes[p.Code] || folders[directory] ||
			!pinPattern.MatchString(p.Password) || (p.SigningCert == "") != (p.SigningPin == "") ||
			p.SigningPin != "" && !pinPattern.MatchString(p.SigningPin) || p.SecureAuthentication && p.SigningPin == "" {
			return nil, ErrConfiguration
		}
		// One partner's folder never holds another's: no folder lies inside
		// another.
		for other := range folders {
			if strings.HasPrefix(directory+"/", other+"/") || strings.HasPrefix(other+"/", directory+"/") {
				return nil, ErrConfiguration
			}
		}
		codes[p.Code], folders[directory] = true, true
		if len(p.RoutedOriginators) > 64 {
			return nil, ErrConfiguration
		}
		if p.SigningCert != "" {
			refs = append(refs, p.SigningCert)
		}
	}
	// Each routed originator belongs to one partner and is not itself a
	// configured partner or this station.
	routed := map[string]bool{}
	for _, p := range cfg.partners() {
		for _, o := range p.RoutedOriginators {
			if !codePattern.MatchString(o) || o == cfg.StationCode || codes[o] || routed[o] {
				return nil, ErrConfiguration
			}
			routed[o] = true
		}
	}
	for i, ref := range refs {
		if !secure.ValidAS2CertificateReference(ref) {
			return nil, ErrConfiguration
		}
		for _, other := range refs[:i] {
			if ref == other {
				return nil, ErrConfiguration
			}
		}
	}
	t, err := service.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || !t.Has("write") {
		return nil, store.ErrForbidden
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	if cfg.Restart {
		// Partials of transfers abandoned for three days are removed.
		if n, err := service.SweepOFTPPartials(ctx, scope, 72*time.Hour); err != nil {
			return nil, err
		} else if n > 0 {
			log.Printf("OFTP2 receive removed %d abandoned restart partials", n)
		}
	}
	if cfg.BufferSize == 0 {
		cfg.BufferSize = 4096
	}
	if cfg.Credit == 0 {
		cfg.Credit = 64
	}
	places := cfg.MaxConcurrent
	if places == 0 {
		places = 32
	}
	return &Server{custody: service, scope: scope, actor: t.Actor, authority: t.AuthorityRevision, cfg: cfg, partners: cfg.partners(),
		door: admission.NewDoor(places), now: time.Now, Timeout: 2 * time.Minute, SignIn: 20 * time.Second}, nil
}

// Serve accepts sessions until ctx ends. A session beyond max_concurrent, or
// beyond its address's quarter of it, is closed at once, before the greeting,
// so the partner retries.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		leave, _ := s.door.Enter(s.door.Peer(conn.RemoteAddr().String()))
		if leave == nil {
			conn.Close()
			continue
		}
		go func() {
			defer leave()
			defer conn.Close()
			if err := s.Session(ctx, conn); err != nil {
				log.Printf("OFTP2 session from %s ended: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

// Session runs one responder session on an accepted connection.
func (s *Server) Session(ctx context.Context, conn net.Conn) error {
	password, err := secure.ReadSecret(s.cfg.StationPassword, 64)
	if err != nil {
		return err
	}
	defer password.Close()
	own := strings.TrimRight(string(password.Bytes), "\r\n")
	if len(own) < 1 || len(own) > 8 || !codePattern.MatchString(own) {
		return ErrConfiguration
	}
	cfg := oftp.ResponderConfig{
		OwnCode: s.cfg.StationCode, OwnPassword: []byte(own),
		BufferSize: s.cfg.BufferSize, Credit: s.cfg.Credit, Timeout: s.Timeout, Restart: s.cfg.Restart,
	}
	// The calling station's SSID code picks its partner; everything after
	// (password, authentication, folder, files, responses) is that
	// partner's alone.
	var key *secure.Secret
	defer func() {
		if key != nil {
			key.Close()
		}
	}()
	var lookupErr error
	signedIn := admission.SignIn(conn, s.SignIn)
	defer signedIn()
	cfg.Partners = func(code string) (*oftp.ResponderPartner, bool) {
		for i := range s.partners {
			p := &s.partners[i]
			if p.Code != code {
				continue
			}
			rp := &oftp.ResponderPartner{
				Password: func(offered []byte) bool {
					ok := secure.EqualDigest(secure.Digest(offered), p.Password)
					if ok {
						signedIn()
					}
					return ok
				},
				Receiver: &receiver{s: s, p: p},
			}
			if p.SecureAuthentication {
				// Both certificates and the key are read for every session,
				// so a changed file is caught before anyone is authenticated.
				ownCert, err := secure.ReadOFTPCertificate(s.cfg.EERPCert, s.cfg.EERPPin)
				if err != nil {
					lookupErr = err
					return nil, false
				}
				partnerCert, err := secure.ReadOFTPCertificate(p.SigningCert, p.SigningPin)
				if err != nil {
					lookupErr = err
					return nil, false
				}
				if key, err = secure.ReadSecret(s.cfg.EERPKey, secure.MaxAS2PrivateKey); err != nil {
					lookupErr = err
					return nil, false
				}
				auth, err := secure.NewOFTPSessionAuth(ownCert, key, s.cfg.EERPPin, partnerCert, p.SigningPin, s.now())
				if err != nil {
					lookupErr = err
					return nil, false
				}
				rp.Auth = loggedAuth{auth: auth, partner: p.Code}
			}
			return rp, true
		}
		return nil, false
	}
	defer clear(cfg.OwnPassword)
	err = oftp.Serve(ctx, conn, cfg, nil)
	if lookupErr != nil {
		return lookupErr
	}
	return err
}

// loggedAuth records each step of secure authentication in the server log:
// the partner proving its key, and this station answering its challenge.
type loggedAuth struct {
	auth    *secure.OFTPSessionAuth
	partner string
}

func (l loggedAuth) Challenge() ([]byte, func([]byte) bool, error) {
	challenge, check, err := l.auth.Challenge()
	if err != nil {
		return nil, nil, err
	}
	return challenge, func(response []byte) bool {
		ok := check(response)
		log.Printf("OFTP2 secure authentication: %s answered this station's %d-octet challenge correctly: %v", l.partner, len(challenge), ok)
		return ok
	}, nil
}

func (l loggedAuth) Answer(challenge []byte) ([]byte, error) {
	plain, err := l.auth.Answer(challenge)
	log.Printf("OFTP2 secure authentication: opened %s's %d-octet challenge with this station's key: %v", l.partner, len(challenge), err == nil)
	return plain, err
}

type receiver struct {
	s *Server
	p *Partner
}

func refuse(reason int, text string) *oftp.Answer { return &oftp.Answer{Reason: reason, Text: text} }

func retryLater() *oftp.Answer {
	return &oftp.Answer{Reason: oftp.FileUnspecified, Retry: true, Text: "temporarily unavailable; retry later"}
}

func printable(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (r *receiver) StartFile(ctx context.Context, f *oftp.SFID) (oftp.Transfer, *oftp.Answer) {
	s := r.s
	// File services travel inside CMS (SFIDENV 1), applied by the sender in
	// the order sign, compress, encrypt (RFC 5024 §6.1):
	// - compressed (SFIDCOMP 1): CMS CompressedData with ZLIB;
	// - signed (SFIDSEC 02 or 03): CMS SignedData, accepted only when the
	//   agreement pins the partner's signing certificate;
	// - encrypted (SFIDSEC 01 or 03): CMS EnvelopedData to this station's
	//   certificate, accepted when the agreement allows it.
	// Any combination is accepted when each service is.
	known := f.Security <= 3 && f.Compression <= 1
	compressed := known && f.Compression == 1 && f.Envelope == 1
	signed := known && f.Security&2 != 0 && f.Envelope == 1 && r.p.SigningPin != ""
	encrypted := known && f.Security&1 != 0 && f.Envelope == 1 && s.cfg.AcceptEncrypted
	switch {
	case f.Destination != s.cfg.StationCode:
		return nil, refuse(oftp.FileInvalidDestination, "this station is "+s.cfg.StationCode)
	case f.Originator != r.p.Code && !slices.Contains(r.p.RoutedOriginators, f.Originator):
		return nil, refuse(oftp.FileInvalidOrigin, "only files originated by "+r.p.Code+" or the stations it routes are accepted")
	case f.Format != 'U' && f.Format != 'T' && f.Format != 'F' && f.Format != 'V':
		return nil, refuse(oftp.FileFormat, "the file format is not one of U, T, F and V")
	case (f.Format == 'F' || f.Format == 'V') && (f.RecordLength < 1 || f.RecordLength > 65535):
		return nil, refuse(oftp.FileRecordLength, "records of 1 to 65535 octets are accepted")
	case f.Security&1 != 0 && !encrypted || (f.Envelope != 0 && !compressed && !signed && !encrypted && f.Security == 0):
		return nil, refuse(oftp.FileEncryptedRefused, "encrypted files are accepted only in a CMS envelope to this station's certificate, when the agreement allows them")
	case f.Security&2 != 0 && !signed:
		return nil, refuse(oftp.FileSignedRefused, "signed files are accepted only in a CMS envelope and when the agreement pins the partner's signing certificate")
	case signed && secure.OFTPFileHash(f.CipherSuite) == nil:
		return nil, refuse(oftp.FileCipherSuite, "signed files use cipher suites 03 to 06 (SHA-256 or SHA-512)")
	case f.Compression != 0 && !compressed:
		return nil, refuse(oftp.FileCompressionRefused, "only ZLIB compression in a CMS envelope is accepted")
	case f.SignedEERP && secure.OFTPFileHash(f.CipherSuite) == nil:
		return nil, refuse(oftp.FileCipherSuite, "signed EERPs use cipher suites 03 to 06 (SHA-256 or SHA-512)")
	case !printable(f.Description):
		return nil, refuse(oftp.FileUnspecified, "the file description contains control characters")
	case f.FileSize > s.custody.MaxFile/1024+1 || f.OriginalSize > s.custody.MaxFile/1024+1:
		return nil, refuse(oftp.FileTooBig, "the file is larger than this station accepts")
	}
	b := store.OFTPInboundBinding{Profile: store.OFTPReceiveProfile, StationCode: s.cfg.StationCode, PartnerCode: r.p.Code,
		Originator: f.Originator, Destination: f.Destination, Dataset: f.Dataset, Date: f.Date, Time: f.Time, UserData: f.User,
		Format: string(f.Format), Description: f.Description, CipherSuite: f.CipherSuite, SignedEERP: f.SignedEERP, RecordLength: f.RecordLength,
		StorageID: s.custody.Disk.Identity(), Authority: s.authority, Routed: f.Originator != r.p.Code}
	if f.SignedEERP {
		b.EERPPin = s.cfg.EERPPin
	}
	if compressed {
		b.Profile, b.Compression = store.OFTPReceiveCompressedProfile, store.OFTPCompressionCMSZlib
	}
	if signed {
		b.Profile, b.Security, b.SignerPin = store.OFTPReceiveSignedProfile, store.OFTPSecurityCMSSigned, r.p.SigningPin
	}
	if encrypted {
		b.Profile, b.Security, b.DecryptionPin = store.OFTPReceiveEncryptedProfile, store.OFTPSecurityCMSEncrypted, s.cfg.EERPPin
	}
	if signed && encrypted {
		b.Security = store.OFTPSecurityCMSSignedEncrypted
	}
	if (compressed && (signed || encrypted)) || (signed && encrypted) {
		b.Profile = store.OFTPReceiveLayeredProfile
	}
	var err error
	if b.Target, err = vpath.Resolve(r.p.Directory, "/"+b.Key()+".bin"); err != nil {
		return nil, refuse(oftp.FileInvalidName, "the file cannot be named")
	}
	seen, err := s.custody.OFTPInboundSeen(ctx, s.scope, s.actor, b)
	switch {
	case errors.Is(err, store.ErrConflict):
		return nil, refuse(oftp.FileDuplicate, "a different file with this dataset name, date and time was already received")
	case errors.Is(err, custody.ErrInput):
		return nil, refuse(oftp.FileUnspecified, "the file's identification is not accepted")
	case err != nil:
		transient(err)
		return nil, retryLater()
	case seen:
		return nil, refuse(oftp.FileDuplicate, "already received")
	}
	// The partner announces the size in whole KiB, rounded up. If the storage
	// has no room for that now, it hears so before it sends anything, with
	// the retry indicator: once space is freed, the same file is welcome.
	kib := f.FileSize
	if b.Profile != store.OFTPReceiveProfile && f.OriginalSize > 0 {
		kib = f.OriginalSize // what is kept is the unpacked original
	}
	if err = s.custody.OFTPRoom(s.scope, b, (kib-1)<<10+1); errors.Is(err, custody.ErrCapacity) {
		log.Printf("OFTP2 receive put off virtual file %s of %d KiB from %s: %v", b.Dataset, kib, b.PartnerCode, err)
		return nil, &oftp.Answer{Reason: oftp.FileUnspecified, Retry: true, Text: "this station's storage has no room for the file now; retry later"}
	} else if err != nil {
		return nil, retryLater()
	}
	return &transfer{r: r, b: b}, nil
}

type transfer struct {
	r *receiver
	b store.OFTPInboundBinding
	// restartable and offset: this file continues from offset octets held
	// in its durable partial (restart agreed, plain U or T file).
	restartable bool
	offset      int64
}

// RestartAt answers the partner's restart request (oftp.Restartable).
// Enveloped files always start over: their envelope is unpacked as it
// arrives and cannot resume mid-stream.
func (t *transfer) RestartAt(ctx context.Context, requested int64) (int64, error) {
	s := t.r.s
	if !s.cfg.Restart || t.b.Compression != "" || t.b.Security != "" || (t.b.Format != "U" && t.b.Format != "T") {
		return 0, nil
	}
	blocks, err := s.custody.OFTPRestartPoint(ctx, s.scope, t.b, requested)
	if err != nil {
		return 0, err
	}
	t.restartable, t.offset = true, blocks*1024
	return blocks, nil
}

func (t *transfer) Receive(ctx context.Context, data io.Reader, finish func() error) error {
	s := t.r.s
	// Certificates and keys are read now, so a changed file is caught here.
	// The layers are opened outermost first: decrypt, then decompress,
	// then verify the signature around the original (RFC 5024 §6.1).
	var layers []custody.OFTPOpener
	if t.b.DecryptionPin != "" {
		certificate, err := secure.ReadOFTPCertificate(s.cfg.EERPCert, t.b.DecryptionPin)
		if err != nil {
			return err
		}
		key, err := secure.ReadSecret(s.cfg.EERPKey, secure.MaxAS2PrivateKey)
		if err != nil {
			return err
		}
		defer key.Close()
		layers = append(layers, func(r io.Reader) (io.Reader, error) {
			return secure.OpenCMSEnveloped(r, t.b.CipherSuite, certificate, key.Bytes, t.b.DecryptionPin, s.now())
		})
	}
	if t.b.Compression != "" && t.b.Security != "" {
		layers = append(layers, func(r io.Reader) (io.Reader, error) { return secure.OpenCMSCompressed(r) })
	}
	if t.b.SignerPin != "" {
		certificate, err := secure.ReadOFTPCertificate(t.r.p.SigningCert, t.r.p.SigningPin)
		if err != nil {
			return err
		}
		layers = append(layers, func(r io.Reader) (io.Reader, error) {
			return secure.OpenCMSSigned(r, t.b.CipherSuite, certificate, t.b.SignerPin, s.now())
		})
	}
	var open custody.OFTPOpener
	if len(layers) > 0 {
		open = func(r io.Reader) (io.Reader, error) {
			for _, layer := range layers {
				var err error
				if r, err = layer(r); err != nil {
					return nil, err
				}
			}
			return r, nil
		}
	}
	var staged *custody.OFTPStaged
	var err error
	if t.restartable {
		staged, err = s.custody.StageOFTPRestartableFile(ctx, s.scope, s.actor, t.b, t.offset, s.custody.MaxFile, data, finish)
	} else {
		staged, err = s.custody.StageOFTPEnvelopedFile(ctx, s.scope, s.actor, t.b, open, s.custody.MaxFile, data, finish)
	}
	var answer *oftp.Answer
	switch {
	case errors.As(err, &answer):
		log.Printf("OFTP2 receive refused virtual file %s from %s after its last octet: %d %s", t.b.Dataset, t.b.PartnerCode, answer.Reason, answer.Text)
		return answer
	case errors.Is(err, custody.ErrFileLimit):
		return refuse(oftp.FileTooBig, "the file is larger than this station accepts")
	case errors.Is(err, custody.ErrInput):
		return refuse(oftp.FileUnspecified, "empty files are not accepted")
	case errors.Is(err, custody.ErrOFTPRecords):
		return refuse(oftp.FileUnspecified, "the unpacked records do not match the announced F or V format")
	case errors.Is(err, custody.ErrOFTPDecryption):
		return refuse(oftp.FileUnspecified, "the file cannot be decrypted with this station's certificate and the agreed cipher")
	case errors.Is(err, custody.ErrOFTPSignature):
		return refuse(oftp.FileUnspecified, "the file signature does not verify with the partner certificate in the agreement")
	case errors.Is(err, custody.ErrOFTPEnvelope):
		return refuse(oftp.FileUnspecified, "the CMS compressed envelope or its ZLIB stream is damaged")
	case errors.Is(err, custody.ErrIntegrity):
		return refuse(oftp.FileDuplicate, "different octets arrived earlier under this dataset name, date and time")
	case err != nil:
		// The session ends without an answer about the file, so the partner
		// sends it again later. That is also right for a full disk or a
		// used-up quota (ErrCapacity): an EFNA would refuse the file for
		// good. Say why for the operator (error classes only, never contents
		// or references).
		log.Printf("OFTP2 receive of virtual file %s from %s stopped: %v", t.b.Dataset, t.b.PartnerCode, err)
		return err
	}
	b := t.b
	b.PayloadSHA256, b.FileHash = staged.SHA256, staged.FileHash
	b.TransmittedSize, b.TransmittedSHA256 = staged.TransmittedSize, staged.TransmittedSHA256
	_, _, err = s.custody.AcceptOFTP(ctx, s.scope, s.actor, b, staged.Size)
	if errors.Is(err, store.ErrConflict) {
		return refuse(oftp.FileDuplicate, "a different file with this dataset name, date and time was already received")
	}
	if err != nil {
		transient(err)
		log.Printf("OFTP2 receive of virtual file %s from %s not accepted: %v", t.b.Dataset, t.b.PartnerCode, err)
	}
	return err
}

func transient(err error) {
	if errors.Is(err, store.ErrForbidden) || errors.Is(err, store.ErrUnauthorized) {
		log.Printf("OFTP2 receive refused: the configured credential no longer has write authority")
	}
}

// Responses builds the EERPs owed to the partner. Each is signed when the
// partner asked for a signed one, with the key read now, so a changed key
// file is caught here.
func (r *receiver) Responses(ctx context.Context, limit int) ([]oftp.Response, error) {
	s := r.s
	owed, err := s.custody.OFTPResponsesOwed(ctx, s.scope, s.actor, s.cfg.StationCode, r.p.Code, limit)
	if err != nil {
		return nil, err
	}
	out := make([]oftp.Response, 0, len(owed))
	for i := range owed {
		record := owed[i]
		// A held file whose intake check was rejected never reaches its
		// destination: the partner gets a NERP, not an EERP.
		kind, build := "EERP", s.eerp
		if record.Held && record.Check == "rejected" {
			kind, build = "NERP", s.nerp
		}
		command, signed, err := build(&record.Binding)
		if err != nil {
			return nil, err
		}
		response := &store.OFTPResponseRecord{Command: kind, ResponseSHA256: secure.Digest(command), Signed: signed,
			EERPPin: record.Binding.EERPPin, SessionPartner: r.p.Code, Authority: s.authority}
		out = append(out, oftp.Response{Command: command, Delivered: func(ctx context.Context) error {
			err := s.custody.RecordOFTPResponse(ctx, s.scope, s.actor, &record, response)
			if errors.Is(err, store.ErrExists) {
				return nil
			}
			return err
		}})
	}
	return out, nil
}

func (s *Server) eerp(b *store.OFTPInboundBinding) ([]byte, bool, error) {
	e := &oftp.EERP{Dataset: b.Dataset, Date: b.Date, Time: b.Time, Destination: b.Originator, Originator: b.Destination}
	if !b.SignedEERP {
		command, err := e.Marshal()
		return command, false, err
	}
	if b.EERPPin != s.cfg.EERPPin {
		// The signing certificate changed since the file was accepted: the
		// record names the one the partner expects.
		return nil, false, ErrConfiguration
	}
	hash, err := hex.DecodeString(b.FileHash)
	if err != nil {
		return nil, false, store.ErrState
	}
	e.Hash = hash
	content, err := e.SignedContent()
	if err != nil {
		return nil, false, err
	}
	cert, err := secure.ReadSecret(s.cfg.EERPCert, secure.MaxAS2Certificate)
	if err != nil {
		return nil, false, err
	}
	defer cert.Close()
	key, err := secure.ReadSecret(s.cfg.EERPKey, secure.MaxAS2PrivateKey)
	if err != nil {
		return nil, false, err
	}
	defer key.Close()
	if e.Signature, err = secure.SignOFTPEERP(content, b.CipherSuite, cert.Bytes, key.Bytes, s.cfg.EERPPin, s.now()); err != nil {
		return nil, false, err
	}
	command, err := e.Marshal()
	return command, true, err
}

// nerpProcessingFailed is NERP reason 34, "File processing failed" (RFC
// 5024 §5.3.14): the file arrived but freightctl's intake checks rejected
// it, so it was never published to its destination.
const nerpProcessingFailed = 34

// nerp builds the negative end-to-end response for a file whose intake
// check was rejected, signed exactly when the partner asked for signed
// responses, over the NERP's signed fields with the same suite and pinned
// key as an EERP.
func (s *Server) nerp(b *store.OFTPInboundBinding) ([]byte, bool, error) {
	n := &oftp.NERP{Dataset: b.Dataset, Date: b.Date, Time: b.Time, Destination: b.Originator, Originator: b.Destination,
		Creator: b.Destination, Reason: nerpProcessingFailed, Text: "rejected by the receiver's intake checks"}
	if !b.SignedEERP {
		command, err := n.Marshal()
		return command, false, err
	}
	if b.EERPPin != s.cfg.EERPPin {
		return nil, false, ErrConfiguration
	}
	hash, err := hex.DecodeString(b.FileHash)
	if err != nil {
		return nil, false, store.ErrState
	}
	n.Hash = hash
	content, err := n.SignedContent()
	if err != nil {
		return nil, false, err
	}
	cert, err := secure.ReadSecret(s.cfg.EERPCert, secure.MaxAS2Certificate)
	if err != nil {
		return nil, false, err
	}
	defer cert.Close()
	key, err := secure.ReadSecret(s.cfg.EERPKey, secure.MaxAS2PrivateKey)
	if err != nil {
		return nil, false, err
	}
	defer key.Close()
	if n.Signature, err = secure.SignOFTPNERP(content, b.CipherSuite, cert.Bytes, key.Bytes, s.cfg.EERPPin, s.now()); err != nil {
		return nil, false, err
	}
	command, err := n.Marshal()
	return command, true, err
}
