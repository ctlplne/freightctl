package crypto

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	smb2 "github.com/cloudsoda/go-smb2"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
)

func TestSMBNamesAreStoredUnchangedByWindowsServers(t *testing.T) {
	for _, ok := range []string{"invoice.csv", "a", "Ünïcødé – report.pdf", ".hidden", "CONSOLE.txt", "com10", "lpt", "a.b.c", strings.Repeat("x", 255)} {
		if !ValidSMBName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "a:b", "a*b", "a?b", `a"b`, "a<b", "a>b", "a|b", "trailing.", "trailing ", " leading", "tab\tname",
		"CON", "con", "nul.txt", "Aux.tar.gz", "COM1", "lpt9.log", "com¹", "CONIN$", "prn .txt", strings.Repeat("x", 256), strings.Repeat("😀", 128)} {
		if ValidSMBName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"", "inbound", "partners/acme/inbound"} {
		if !ValidSMBFolder(ok) {
			t.Errorf("folder %q refused", ok)
		}
	}
	for _, bad := range []string{"/", "/abs", "a//b", "a/", "a/../b", "a/./b", `a\b`, "a/CON", strings.Repeat("a/", 16) + "a"} {
		if ValidSMBFolder(bad) {
			t.Errorf("folder %q accepted", bad)
		}
	}
	if smbPath("", "x") != "x" || smbPath("a/b", "x") != `a\b\x` {
		t.Fatal("SMB path join")
	}
}

func TestSMBDestinationIsExact(t *testing.T) {
	good := SMBDestination{Address: "192.0.2.10:445", ServerName: "files.example.test", Share: "partners", Domain: "EXAMPLE", User: "freightctl-acme",
		PasswordFile: "/etc/freightctl/smb-password", PasswordSHA256: strings.Repeat("a", 64)}
	if ValidateSMBDestination(good) != nil {
		t.Fatal("good destination refused")
	}
	noDomain := good
	noDomain.Domain = ""
	if ValidateSMBDestination(noDomain) != nil {
		t.Fatal("workgroup-less destination refused")
	}
	edits := map[string]func(*SMBDestination){
		"name of one label":   func(d *SMBDestination) { d.Address = "fileserver:445" },
		"no port":             func(d *SMBDestination) { d.Address = "192.0.2.10" },
		"unspecified address": func(d *SMBDestination) { d.Address = "0.0.0.0:445" },
		"leading zero port":   func(d *SMBDestination) { d.Address = "192.0.2.10:0445" },
		"IP server name":      func(d *SMBDestination) { d.ServerName = "192.0.2.10" },
		"upper server name":   func(d *SMBDestination) { d.ServerName = "FILES.example.test" },
		"bad server name":     func(d *SMBDestination) { d.ServerName = "files_example" },
		"IPC share":           func(d *SMBDestination) { d.Share = "ipc$" },
		"share with slash":    func(d *SMBDestination) { d.Share = "a/b" },
		"empty share":         func(d *SMBDestination) { d.Share = "" },
		"domain with space":   func(d *SMBDestination) { d.Domain = "EX AMPLE" },
		"user with domain":    func(d *SMBDestination) { d.User = `EXAMPLE\acme` },
		"user with at":        func(d *SMBDestination) { d.User = "acme@example" },
		"relative password":   func(d *SMBDestination) { d.PasswordFile = "smb-password" },
		"unclean password":    func(d *SMBDestination) { d.PasswordFile = "/etc/../smb-password" },
		"short pin":           func(d *SMBDestination) { d.PasswordSHA256 = "aa" },
		"upper pin":           func(d *SMBDestination) { d.PasswordSHA256 = strings.Repeat("A", 64) },
	}
	for name, edit := range edits {
		d := good
		edit(&d)
		if ValidateSMBDestination(d) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func smbFrame(proto [4]byte, payload int) []byte {
	f := make([]byte, 8+payload)
	binary.BigEndian.PutUint32(f, uint32(4+payload))
	copy(f[4:], proto[:])
	return f
}

func TestSMBGuardRefusesPlaintextAfterSignIn(t *testing.T) {
	plain, sealed, smb1, compressed := smbFrame(smbPlain, 60), smbFrame(smbTransform, 80), smbFrame([4]byte{0xFF, 'S', 'M', 'B'}, 30), smbFrame([4]byte{0xFC, 'S', 'M', 'B'}, 30)
	var f smbFramer
	// Before sign-in, plain SMB2 and transform frames pass, even split at
	// any byte.
	stream := append(append([]byte{}, plain...), sealed...)
	for i := 0; i < len(stream); i++ {
		if !f.scan(stream[i:i+1], false) {
			t.Fatalf("byte %d of a valid stream refused", i)
		}
	}
	if !(&smbFramer{}).scan(append(append([]byte{}, sealed...), sealed...), true) {
		t.Fatal("encrypted frames refused after sign-in")
	}
	for name, c := range map[string]struct {
		frame     []byte
		encrypted bool
	}{
		"plain after sign-in":    {plain, true},
		"SMB1 before sign-in":    {smb1, false},
		"compressed":             {compressed, false},
		"length shorter than id": {append([]byte{0, 0, 0, 2}, smbPlain[:]...), false},
		"length over 24 bits":    {append([]byte{1, 0, 0, 8}, smbPlain[:]...), false},
	} {
		var g smbFramer
		if g.scan(c.frame, c.encrypted) {
			t.Errorf("%s passed", name)
		}
	}
	// A plain frame hidden after an allowed one in the same write is found.
	var g smbFramer
	if g.scan(append(append([]byte{}, sealed...), plain...), true) {
		t.Fatal("trailing plain frame passed")
	}

	// Over a real socket: once encryption is required, a plaintext write is
	// refused before it reaches the peer and the connection is closed.
	client, server := net.Pipe()
	defer server.Close()
	guard := &smbGuard{Conn: client}
	go func() { buf := make([]byte, 1024); server.Read(buf) }()
	if _, err := guard.Write(plain); err != nil {
		t.Fatal(err)
	}
	guard.requireEncryption()
	if _, err := guard.Write(smbFrame(smbPlain, 10)); !errors.Is(err, ErrSMBEncryption) || !guard.violated() {
		t.Fatalf("plaintext write after sign-in: %v", err)
	}
	if _, err := guard.Write(sealed); !errors.Is(err, ErrSMBEncryption) {
		t.Fatal("guard accepted writes after a refusal")
	}
	// A plaintext answer from the server is refused on read.
	c2, s2 := net.Pipe()
	defer s2.Close()
	reader := &smbGuard{Conn: c2}
	reader.requireEncryption()
	go func() { s2.Write(smbFrame(smbPlain, 10)) }()
	if _, err := reader.Read(make([]byte, 64)); !errors.Is(err, ErrSMBEncryption) {
		t.Fatalf("plaintext read after sign-in: %v", err)
	}
}

func TestSMBStatusesMapToStableRefusals(t *testing.T) {
	for code, want := range map[uint32]error{
		smbStatusAccessDenied: ErrSMBDenied, smbStatusNetworkAccessDenied: ErrSMBDenied, smbStatusSharingViolation: ErrSMBDenied,
		smbStatusLogonFailure: ErrSMBCredential, smbStatusPasswordExpired: ErrSMBCredential, smbStatusAccountDisabled: ErrSMBCredential,
		smbStatusAccountLocked: ErrSMBCredential, smbStatusAccountRestriction: ErrSMBCredential,
		smbStatusBadNetworkName: ErrSMBNotFound, smbStatusPathNotFound: ErrSMBNotFound, smbStatusNameNotFound: os.ErrNotExist,
		smbStatusNameCollision: ErrSMBOccupied, smbStatusDiskFull: ErrSMBBusy, smbStatusQuotaExceeded: ErrSMBBusy, smbStatusInsuffResources: ErrSMBBusy,
		0xC0000001: ErrSMB,
	} {
		wrapped := &os.PathError{Op: "open", Path: "x", Err: &smb2.ResponseError{Code: code}}
		if got := smbFailure(wrapped); !errors.Is(got, want) {
			t.Errorf("status %#x mapped to %v, want %v", code, got, want)
		}
	}
	// The engine's own sentinels, wrapped as it wraps them.
	for sentinel, want := range map[error]error{os.ErrNotExist: os.ErrNotExist, os.ErrExist: ErrSMBOccupied, os.ErrPermission: ErrSMBDenied} {
		if got := smbFailure(&os.LinkError{Op: "rename", Old: "a", New: "b", Err: sentinel}); !errors.Is(got, want) || errors.Is(got, ErrSMB) && want != ErrSMB {
			t.Errorf("%v mapped to %v, want %v", sentinel, got, want)
		}
	}
	if !errors.Is(smbFailure(errors.New("eof")), ErrSMB) {
		t.Fatal("transport error not generic")
	}
}

func TestSMBClientRefusesBadInputsAndChangedPasswordBeforeConnecting(t *testing.T) {
	dir := t.TempDir()
	password := filepath.Join(dir, "smb-password")
	if err := os.WriteFile(password, []byte("correct horse"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A listener that fails the test if anything connects.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
			t.Error("client connected despite a refused input")
		}
	}()
	d := SMBDestination{Address: l.Addr().String(), ServerName: "files.example.test", Share: "partners", User: "acme", PasswordFile: password, PasswordSHA256: Digest([]byte("correct horse"))}
	ok := func() error { return nil }
	digest := strings.Repeat("0", 64)
	id := "11111111-1111-4111-8111-111111111111"
	for name, call := range map[string]func() error{
		"bad name": func() error {
			_, err := NewSMBDeliveryClient(egresstest.Here(context.Background()), d, "in", "CON", id, 1, digest, ok)
			return err
		},
		"bad folder": func() error {
			_, err := NewSMBDeliveryClient(egresstest.Here(context.Background()), d, "../in", "a.csv", id, 1, digest, ok)
			return err
		},
		"bad delivery": func() error {
			_, err := NewSMBDeliveryClient(egresstest.Here(context.Background()), d, "in", "a.csv", "a/b", 1, digest, ok)
			return err
		},
		"negative size": func() error {
			_, err := NewSMBDeliveryClient(egresstest.Here(context.Background()), d, "in", "a.csv", id, -1, digest, ok)
			return err
		},
		"bad digest": func() error {
			_, err := NewSMBDeliveryClient(egresstest.Here(context.Background()), d, "in", "a.csv", id, 1, "x", ok)
			return err
		},
		"no authority": func() error {
			_, err := NewSMBDeliveryClient(egresstest.Here(context.Background()), d, "in", "a.csv", id, 1, digest, nil)
			return err
		},
		"authority fails": func() error {
			_, err := NewSMBDeliveryClient(egresstest.Here(context.Background()), d, "in", "a.csv", id, 1, digest, func() error { return context.Canceled })
			return err
		},
	} {
		if err := call(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	changed := d
	changed.PasswordSHA256 = Digest([]byte("other"))
	if _, err := NewSMBDeliveryClient(egresstest.Here(context.Background()), changed, "in", "a.csv", id, 1, digest, ok); !errors.Is(err, ErrSMBTrust) {
		t.Fatalf("changed password reference: %v", err)
	}
	missing := d
	missing.PasswordFile = filepath.Join(dir, "absent")
	if _, err := NewSMBDeliveryClient(egresstest.Here(context.Background()), missing, "in", "a.csv", id, 1, digest, ok); !errors.Is(err, ErrSMBTrust) {
		t.Fatalf("missing password reference: %v", err)
	}
}
