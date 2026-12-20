package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"github.com/ctlplne/freightctl/internal/durablefs"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

const AuditFormat = "freightctl-audit-snapshot-v1"
const ActivityReportFormat = "freightctl-activity-report-snapshot-v1"

// SupportBundleFormat names a support bundle's signed manifest. The manifest
// carries this name inside its own bytes, so a signed manifest can never be
// read as an audit or activity-report snapshot, nor the other way round.
const SupportBundleFormat = "freightctl-support-bundle-v1"

// AuditSegmentFormat names one signed segment of a segmented audit export:
// a contiguous run of events in recorded order that also names the
// segment before it, so segments can be neither dropped, reordered nor
// read as a whole snapshot.
const AuditSegmentFormat = "freightctl-audit-segment-v1"
const MaxAuditPayload = 16 << 20

// Byte slices encode as base64 in JSON, preserving the exact signed serialization.
type SignedAudit struct {
	Format         string `json:"format"`
	Payload        []byte `json:"payload_base64"`
	Signature      []byte `json:"signature_base64"`
	PublicKeyPEM   string `json:"public_key_pem"`
	KeyFingerprint string `json:"key_sha256_der"`
}

func writeExclusive(path string, data []byte) error {
	f, err := protectedfs.CreateExclusive(path)
	if err != nil {
		return errors.New("identity target already exists or cannot be created")
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return durablefs.SyncDirectory(directory)
}

// GenerateAuditIdentity creates a local signing identity; publication is a separate action.
func GenerateAuditIdentity(privatePath, publicPath string) error {
	if privatePath == publicPath {
		return errors.New("private and public identity paths must differ")
	}
	for _, path := range []string{privatePath, publicPath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("identity targets must both be new files")
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer Clear(private)
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return err
	}
	defer Clear(key)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	defer Clear(encoded)
	pub, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return err
	}
	if err = writeExclusive(privatePath, encoded); err != nil {
		return err
	}
	return writeExclusive(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
}

func SignAuditPayload(keyPath string, payload []byte) (*SignedAudit, error) {
	return SignAuditPayloadFormat(keyPath, payload, AuditFormat)
}

// SignAuditPayloadFormat binds the signed bytes to one of the two audited
// export schemas. Callers cannot invent a format name for unrelated bytes.
func SignAuditPayloadFormat(keyPath string, payload []byte, format string) (*SignedAudit, error) {
	if format != AuditFormat && format != ActivityReportFormat && format != SupportBundleFormat && format != AuditSegmentFormat {
		return nil, errors.New("unknown audit signing format")
	}
	if len(payload) > MaxAuditPayload {
		return nil, errors.New("audit payload exceeds signing bound")
	}
	private, err := readEd25519Identity(keyPath)
	if err != nil {
		return nil, err
	}
	defer Clear(private)
	pub, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		return nil, err
	}
	return &SignedAudit{Format: format, Payload: payload, Signature: ed25519.Sign(private, payload), PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})), KeyFingerprint: Digest(pub)}, nil
}

// readEd25519Identity reads one protected PKCS8 Ed25519 private key, as
// GenerateAuditIdentity writes it. The caller clears the returned key.
func readEd25519Identity(keyPath string) (ed25519.PrivateKey, error) {
	secret, err := ReadSecret(keyPath, 4096)
	if err != nil {
		return nil, err
	}
	defer secret.Close()
	block, rest := pem.Decode(secret.Bytes)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errors.New("signing identity must be one PKCS8 private key")
	}
	defer Clear(block.Bytes)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid signing identity")
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("signing policy requires Ed25519")
	}
	return private, nil
}

// VerifySignedAudit checks the exact retained bytes and embedded public key.
// Callers still need a separately trusted key to decide who signed them.
func VerifySignedAudit(e *SignedAudit, format string) error {
	if e == nil || e.Format != format || (format != AuditFormat && format != ActivityReportFormat && format != AuditSegmentFormat) ||
		len(e.Payload) == 0 || len(e.Payload) > MaxAuditPayload || len(e.Signature) != ed25519.SignatureSize ||
		len(e.PublicKeyPEM) == 0 || len(e.PublicKeyPEM) > 4096 {
		return errors.New("invalid signed audit envelope")
	}
	block, rest := pem.Decode([]byte(e.PublicKeyPEM))
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 || Digest(block.Bytes) != e.KeyFingerprint {
		return errors.New("invalid audit public key binding")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	public, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok || !ed25519.Verify(public, e.Payload, e.Signature) {
		return errors.New("signed audit bytes failed verification")
	}
	return nil
}
