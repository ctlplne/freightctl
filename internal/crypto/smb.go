package crypto

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	smb2 "github.com/cloudsoda/go-smb2"
)

// SMB delivery writes one file into one folder of one SMB share on a
// partner's file server (Windows Server, a NAS, Samba).
//
// It works like slipping a sealed envelope under a door. The envelope is a
// hidden partial file, .freightctl-<delivery>.partial, written in full,
// flushed and read back before anyone is meant to look. Then it is renamed
// to its final name in one step, and only if that name is free: the server
// is asked not to replace anything (ReplaceIfExists=0). A reader therefore
// sees either nothing or the whole file, and a file someone else put there
// is never overwritten.
//
// Who is behind the door is checked by the session itself. SMB 3.1.1 with
// NTLMv2 derives the signing and encryption keys from the account password,
// so only a server that knows the password can answer, and pre-authentication
// integrity binds the negotiation so nobody can downgrade it. freightctl
// additionally refuses any frame after sign-in that is not encrypted, so
// file names, bytes and answers never cross the network in clear.
var (
	ErrSMB           = errors.New("SMB identity, authority or protocol acknowledgement failed")
	ErrSMBTrust      = errors.New("SMB password reference changed")
	ErrSMBEncryption = errors.New("SMB server did not encrypt the session")
	ErrSMBDenied     = errors.New("SMB server denied this account the operation")
	ErrSMBCredential = errors.New("SMB server refused the account credential")
	ErrSMBNotFound   = errors.New("SMB share or folder is absent")
	ErrSMBBusy       = errors.New("SMB server is out of space or resources")
	ErrSMBOccupied   = errors.New("SMB file name already exists")
)

// NTSTATUS values freightctl distinguishes ([MS-ERREF] 2.3.1).
const (
	smbStatusAccessDenied        = 0xC0000022
	smbStatusNameNotFound        = 0xC0000034
	smbStatusNameCollision       = 0xC0000035
	smbStatusPathNotFound        = 0xC000003A
	smbStatusSharingViolation    = 0xC0000043
	smbStatusQuotaExceeded       = 0xC0000044
	smbStatusLogonFailure        = 0xC000006D
	smbStatusPasswordExpired     = 0xC0000071
	smbStatusAccountDisabled     = 0xC0000072
	smbStatusDiskFull            = 0xC000007F
	smbStatusNetworkAccessDenied = 0xC00000CA
	smbStatusBadNetworkName      = 0xC00000CC
	smbStatusInsuffResources     = 0xC0000205
	smbStatusAccountRestriction  = 0xC000006E
	smbStatusAccountLocked       = 0xC0000234
)

const (
	smbDialect311  = 0x0311
	smbChunk       = 1 << 20
	smbMaxFileSize = 1 << 40
)

type SMBDestination struct {
	Address string `json:"address"`
	// ServerName is the server's NetBIOS or DNS name: the UNC host
	// (\\server\share) and the NTLM target cifs/<server>.
	ServerName     string `json:"server_name"`
	Share          string `json:"share"`
	Domain         string `json:"domain"`
	User           string `json:"user"`
	PasswordFile   string `json:"password_reference"`
	PasswordSHA256 string `json:"password_sha256"`
}

var (
	smbShare  = regexp.MustCompile(`^[A-Za-z0-9._$-]{1,80}$`)
	smbDomain = regexp.MustCompile(`^[A-Za-z0-9._-]{0,255}$`)
	smbUser   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,104}$`)
	smbDevice = regexp.MustCompile(`^(?i)(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)$`)
)

// ValidSMBName accepts one path component a Windows file server stores
// unchanged: no separators or reserved characters, no control characters,
// no trailing dot or space, not a device name with or without an extension,
// at most 255 UTF-16 units, and not "." or "..".
func ValidSMBName(name string) bool {
	if !ftpsText(name, 1024) || name == "." || name == ".." || strings.ContainsAny(name, `\/:*?"<>|`) ||
		strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") || strings.HasPrefix(name, " ") || len(utf16.Encode([]rune(name))) > 255 {
		return false
	}
	base, _, _ := strings.Cut(name, ".")
	return !smbDevice.MatchString(strings.TrimRight(base, " "))
}

// ValidSMBFolder accepts a relative folder of 1 to 16 valid components
// separated by "/", or "" for the share's root.
func ValidSMBFolder(folder string) bool {
	if folder == "" {
		return true
	}
	parts := strings.Split(folder, "/")
	if len(parts) > 16 || len(folder) > 1024 {
		return false
	}
	for _, p := range parts {
		if !ValidSMBName(p) {
			return false
		}
	}
	return true
}

func ValidateSMBDestination(d SMBDestination) error {
	host, _, err := net.SplitHostPort(d.Address)
	if err != nil || !ValidHTTPSPeer(d.Address, "freightctl.invalid") || net.ParseIP(host) == nil {
		return ErrSMB
	}
	server := strings.ToLower(d.ServerName)
	if !httpsReadServerName(server) || server != d.ServerName || net.ParseIP(d.ServerName) != nil || !smbShare.MatchString(d.Share) ||
		strings.EqualFold(d.Share, "IPC$") || !smbDomain.MatchString(d.Domain) || !smbUser.MatchString(d.User) || !httpsReadDigest(d.PasswordSHA256) ||
		!filepath.IsAbs(d.PasswordFile) || filepath.Clean(d.PasswordFile) != d.PasswordFile || !ftpsText(d.PasswordFile, 1024) {
		return ErrSMB
	}
	return nil
}

// smbPath joins a validated folder and name with the SMB separator.
func smbPath(folder, name string) string {
	if folder == "" {
		return name
	}
	return strings.ReplaceAll(folder, "/", `\`) + `\` + name
}

// smbGuard sits between the SMB engine and the socket and reads the 4-byte
// direct-TCP length and the 4-byte protocol identifier of every frame in
// both directions. SMB1 (0xFF 'SMB') and compressed (0xFC 'SMB') frames are
// always refused. Once sign-in has finished, every frame must be an
// encrypted transform frame (0xFD 'SMB'); a plaintext frame is refused
// before it is sent or delivered, and the connection is closed.
type smbGuard struct {
	net.Conn
	mu        sync.Mutex
	encrypted bool
	failed    bool
	in, out   smbFramer
}

type smbFramer struct {
	head      [8]byte
	have      int
	remaining int
}

var (
	smbPlain     = [4]byte{0xFE, 'S', 'M', 'B'}
	smbTransform = [4]byte{0xFD, 'S', 'M', 'B'}
)

// scan advances over p and reports whether every frame start in it is
// allowed.
func (f *smbFramer) scan(p []byte, encrypted bool) bool {
	for len(p) > 0 {
		if f.remaining > 0 {
			n := min(f.remaining, len(p))
			f.remaining -= n
			p = p[n:]
			continue
		}
		n := copy(f.head[f.have:], p)
		f.have += n
		p = p[n:]
		if f.have < 8 {
			return true
		}
		length := int(binary.BigEndian.Uint32(f.head[:4]))
		var proto [4]byte
		copy(proto[:], f.head[4:])
		if f.head[0] != 0 || length < 4 || proto != smbTransform && (encrypted || proto != smbPlain) {
			return false
		}
		f.remaining, f.have = length-4, 0
	}
	return true
}

func (g *smbGuard) requireEncryption() {
	g.mu.Lock()
	g.encrypted = true
	g.mu.Unlock()
}

func (g *smbGuard) refuse() {
	g.failed = true
	g.Conn.Close()
}

func (g *smbGuard) Write(p []byte) (int, error) {
	g.mu.Lock()
	ok := !g.failed && g.out.scan(p, g.encrypted)
	if !ok {
		g.refuse()
	}
	g.mu.Unlock()
	if !ok {
		return 0, ErrSMBEncryption
	}
	return g.Conn.Write(p)
}

func (g *smbGuard) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	if n > 0 {
		g.mu.Lock()
		ok := !g.failed && g.in.scan(p[:n], g.encrypted)
		if !ok {
			g.refuse()
		}
		g.mu.Unlock()
		if !ok {
			return 0, ErrSMBEncryption
		}
	}
	return n, err
}

func (g *smbGuard) violated() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.failed
}

// SMBFile is what a read-back observed.
type SMBFile struct {
	Size    int64
	SHA256  string
	ModTime time.Time
}

// SMBDeliveryClient binds one exact folder, final name, size and SHA-256.
// It can stat and read the final name, create and remove only this
// delivery's partial file, and rename that partial file to the final name
// without replacing anything. It has no other path, delete or overwrite
// capability.
type SMBDeliveryClient struct {
	guard   *smbGuard
	session *smb2.Session
	share   *smb2.Share
	final   string
	partial string
	size    int64
	digest  string
	check   func() error
}

// NewSMBDeliveryClient signs in with NTLMv2 over SMB 3.1.1 to the pinned
// address, requires signing and an encrypted session, and mounts the share.
func NewSMBDeliveryClient(ctx context.Context, d SMBDestination, folder, name, delivery string, size int64, digest string, check func() error) (*SMBDeliveryClient, error) {
	if ValidateSMBDestination(d) != nil || !ValidSMBFolder(folder) || !ValidSMBName(name) || !s3Segment.MatchString(delivery) || !ValidSMBName(".freightctl-"+delivery+".partial") ||
		size < 0 || size > smbMaxFileSize || !httpsReadDigest(digest) || check == nil {
		return nil, ErrSMB
	}
	if err := check(); err != nil {
		return nil, err
	}
	secret, err := ReadSecret(d.PasswordFile, 1024)
	if err != nil {
		return nil, ErrSMBTrust
	}
	defer secret.Close()
	if !EqualString(Digest(secret.Bytes), d.PasswordSHA256) || len(secret.Bytes) == 0 {
		return nil, ErrSMBTrust
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", d.Address)
	if err != nil {
		return nil, ErrSMB
	}
	guard := &smbGuard{Conn: raw}
	setup, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// The engine keeps the password as a Go string for the NTLM exchange;
	// it is dropped with the initiator once the session exists.
	smbDialer := &smb2.Dialer{Negotiator: smb2.Negotiator{RequireMessageSigning: true, SpecifiedDialect: smbDialect311},
		Initiator: &smb2.NTLMInitiator{User: d.User, Password: string(secret.Bytes), Domain: d.Domain, TargetSPN: "cifs/" + d.ServerName}}
	session, err := smbDialer.DialConn(setup, guard, d.Address)
	smbDialer.Initiator = nil
	if err != nil {
		raw.Close()
		if guard.violated() {
			return nil, ErrSMBEncryption
		}
		return nil, smbFailure(err)
	}
	// From here on every frame must be encrypted. A server that signs but
	// does not encrypt fails at the next exchange.
	guard.requireEncryption()
	c := &SMBDeliveryClient{guard: guard, session: session.WithContext(ctx), final: smbPath(folder, delivery+"-"+name),
		partial: smbPath(folder, ".freightctl-"+delivery+".partial"), size: size, digest: digest, check: check}
	share, err := c.session.Mount(`\\` + d.ServerName + `\` + d.Share)
	if err != nil {
		err = c.failure(err)
		c.Close()
		return nil, err
	}
	c.share = share.WithContext(ctx)
	return c, nil
}

func (c *SMBDeliveryClient) Close() error {
	if c.share != nil {
		_ = c.share.Umount()
	}
	if c.session != nil && !c.guard.violated() {
		_ = c.session.Logoff()
	}
	return c.guard.Conn.Close()
}

// FinalName and PartialName are the share-relative names this client binds.
func (c *SMBDeliveryClient) FinalName() string   { return c.final }
func (c *SMBDeliveryClient) PartialName() string { return c.partial }

func smbFailure(err error) error {
	// The engine already turns the commonest statuses into os sentinels:
	// OBJECT_NAME_COLLISION, OBJECT_NAME/PATH_NOT_FOUND and ACCESS_DENIED.
	switch {
	case errors.Is(err, os.ErrNotExist):
		return os.ErrNotExist
	case errors.Is(err, os.ErrExist):
		return ErrSMBOccupied
	case errors.Is(err, os.ErrPermission):
		return ErrSMBDenied
	}
	var re *smb2.ResponseError
	if !errors.As(err, &re) {
		return ErrSMB
	}
	switch re.Code {
	case smbStatusAccessDenied, smbStatusNetworkAccessDenied, smbStatusSharingViolation:
		return ErrSMBDenied
	case smbStatusLogonFailure, smbStatusPasswordExpired, smbStatusAccountDisabled, smbStatusAccountRestriction, smbStatusAccountLocked:
		return ErrSMBCredential
	case smbStatusBadNetworkName, smbStatusPathNotFound:
		return ErrSMBNotFound
	case smbStatusNameNotFound:
		return os.ErrNotExist
	case smbStatusNameCollision:
		return ErrSMBOccupied
	case smbStatusDiskFull, smbStatusQuotaExceeded, smbStatusInsuffResources:
		return ErrSMBBusy
	}
	return ErrSMB
}

// failure maps an engine error, preferring the encryption refusal when the
// guard closed the connection.
func (c *SMBDeliveryClient) failure(err error) error {
	if c.guard.violated() {
		return ErrSMBEncryption
	}
	return smbFailure(err)
}

func (c *SMBDeliveryClient) stat(name string) (os.FileInfo, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	info, err := c.share.Stat(name)
	if err != nil {
		return nil, c.failure(err)
	}
	return info, nil
}

// RequireAbsent refuses if anything exists at the final name. Windows and
// most Samba shares compare names without case, so "A.csv" occupies "a.csv".
func (c *SMBDeliveryClient) RequireAbsent(ctx context.Context) error {
	_, err := c.stat(c.final)
	switch {
	case err == nil:
		return ErrSMBOccupied
	case errors.Is(err, os.ErrNotExist):
		return nil
	}
	return err
}

// Upload writes the custody file to the partial name and reads it back.
// A partial file left by an earlier attempt of this delivery is removed
// first; nobody else is meant to write that name.
func (c *SMBDeliveryClient) Upload(ctx context.Context, source *os.File) error {
	if source == nil {
		return ErrSMB
	}
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != c.size {
		return ErrSMB
	}
	if _, err = c.stat(c.partial); err == nil {
		if err = c.share.Remove(c.partial); err != nil {
			return c.failure(err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = c.check(); err != nil {
		return err
	}
	f, err := c.share.OpenFile(c.partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// SMB answers "path not found" and "name not found" alike; a create
		// that finds nothing means the folder itself is missing.
		if err = c.failure(err); errors.Is(err, os.ErrNotExist) {
			return ErrSMBNotFound
		}
		return err
	}
	hash := sha256.New()
	buf := make([]byte, smbChunk)
	var sent int64
	for sent < c.size {
		if err = errors.Join(ctx.Err(), c.check()); err != nil {
			f.Close()
			return err
		}
		n, rerr := source.ReadAt(buf[:min(int64(len(buf)), c.size-sent)], sent)
		if n == 0 || rerr != nil && !(errors.Is(rerr, io.EOF) && int64(n) == c.size-sent) {
			f.Close()
			return ErrSMB
		}
		hash.Write(buf[:n])
		if _, err = f.WriteAt(buf[:n], sent); err != nil {
			f.Close()
			return c.failure(err)
		}
		sent += int64(n)
	}
	if hex.EncodeToString(hash.Sum(nil)) != c.digest {
		f.Close()
		return ErrSMB
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return c.failure(err)
	}
	if err = f.Close(); err != nil {
		return c.failure(err)
	}
	if _, err = c.read(ctx, c.partial); err != nil {
		return err
	}
	return nil
}

// Publish renames the verified partial file to the final name only if the
// final name is free.
func (c *SMBDeliveryClient) Publish(ctx context.Context) error {
	if err := errors.Join(ctx.Err(), c.check()); err != nil {
		return err
	}
	if err := c.share.RenameNoReplace(c.partial, c.final); err != nil {
		return c.failure(err)
	}
	return nil
}

// RequireRenamed refuses while this delivery's partial file still exists.
// The rename that publishes the file removes the partial name in the same
// step, so a partial file that is still there proves this delivery never
// renamed anything, and any bytes at the final name came from someone else.
func (c *SMBDeliveryClient) RequireRenamed(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := c.stat(c.partial)
	switch {
	case err == nil:
		return ErrSMBOccupied
	case errors.Is(err, os.ErrNotExist):
		return nil
	}
	return err
}

// VerifyFinal reads every byte at the final name and requires the exact
// size and SHA-256.
func (c *SMBDeliveryClient) VerifyFinal(ctx context.Context) (*SMBFile, error) {
	return c.read(ctx, c.final)
}

func (c *SMBDeliveryClient) read(ctx context.Context, name string) (*SMBFile, error) {
	if err := errors.Join(ctx.Err(), c.check()); err != nil {
		return nil, err
	}
	f, err := c.share.Open(name)
	if err != nil {
		return nil, c.failure(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != c.size {
		if err != nil {
			return nil, c.failure(err)
		}
		return nil, ErrSMB
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, c.size+1))
	if err != nil {
		return nil, c.failure(err)
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if n != c.size || sum != c.digest {
		return nil, ErrSMB
	}
	return &SMBFile{Size: n, SHA256: sum, ModTime: info.ModTime().UTC()}, nil
}
