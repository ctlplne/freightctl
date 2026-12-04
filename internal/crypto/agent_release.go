package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"
)

// AgentReleaseFormat names the signed agent update manifest. A manifest is
// a small JSON payload saying "release N of the agent for this platform is
// the file F with exactly these bytes"; an Ed25519 signature over the exact
// payload bytes lets an agent believe it only if the key it pinned at
// enrollment made the signature. See docs/agents.md.
const AgentReleaseFormat = "freightctl-agent-release-v1"

// MaxAgentReleaseSize bounds the binary an agent will download and install.
const MaxAgentReleaseSize = 512 << 20

// MaxSignedAgentRelease bounds the signed manifest file itself.
const MaxSignedAgentRelease = 4 << 10

var (
	// ErrAgentReleaseKey: the manifest was signed by a key other than the
	// pinned one (or the pinned key is unusable).
	ErrAgentReleaseKey = errors.New("agent release was not signed by the pinned key")
	// ErrAgentReleaseSignature: the pinned key's fingerprint is named but
	// the signature does not match the payload bytes.
	ErrAgentReleaseSignature = errors.New("agent release signature does not verify")
	// ErrAgentReleaseManifest: the envelope or payload breaks the format.
	ErrAgentReleaseManifest = errors.New("invalid agent release manifest")
)

type AgentRelease struct {
	Format   string `json:"format"`
	Release  int64  `json:"release"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
	File     string `json:"file"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

// SignedAgentRelease carries the exact signed payload bytes; byte slices
// encode as base64 in JSON.
type SignedAgentRelease struct {
	Payload        []byte `json:"payload_base64"`
	Signature      []byte `json:"signature_base64"`
	KeyFingerprint string `json:"key_sha256_der"`
}

var (
	releasePlatform = regexp.MustCompile(`^[a-z0-9]{1,16}/[a-z0-9]{1,16}$`)
	releaseDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (r AgentRelease) valid() bool {
	return r.Format == AgentReleaseFormat && r.Release >= 1 && r.Release <= 1<<53 &&
		r.Version != "" && len(r.Version) <= 64 && strings.IndexFunc(r.Version, func(c rune) bool { return c > unicode.MaxASCII || !unicode.IsGraphic(c) || c == ' ' }) < 0 &&
		releasePlatform.MatchString(r.Platform) && releaseDigest.MatchString(r.SHA256) && r.Size >= 1 && r.Size <= MaxAgentReleaseSize &&
		r.File != "" && len(r.File) <= 128 && r.File != "." && r.File != ".." && !strings.ContainsAny(r.File, `/\`) && r.File[0] != '.' &&
		strings.IndexFunc(r.File, func(c rune) bool { return c > unicode.MaxASCII || !unicode.IsGraphic(c) || c == ' ' }) < 0
}

// SignAgentRelease signs a manifest with an Ed25519 identity made by
// GenerateAuditIdentity. Signing happens wherever releases are built, not
// on the server: freightctl only carries the signed file to agents.
func SignAgentRelease(keyPath string, r AgentRelease) (*SignedAgentRelease, error) {
	r.Format = AgentReleaseFormat
	if !r.valid() {
		return nil, ErrAgentReleaseManifest
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return nil, err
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
	return &SignedAgentRelease{Payload: payload, Signature: ed25519.Sign(private, payload), KeyFingerprint: Digest(pub)}, nil
}

// ParseAgentReleaseKey accepts exactly one PEM Ed25519 public key.
func ParseAgentReleaseKey(publicPEM []byte) (fingerprint string, err error) {
	_, fingerprint, err = agentReleaseKey(publicPEM)
	return fingerprint, err
}

func agentReleaseKey(publicPEM []byte) (ed25519.PublicKey, string, error) {
	block, rest := pem.Decode(publicPEM)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", ErrAgentReleaseKey
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	public, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, "", ErrAgentReleaseKey
	}
	return public, Digest(block.Bytes), nil
}

// VerifyAgentRelease reads a signed manifest (at most MaxSignedAgentRelease
// bytes) and returns its payload only if the pinned key signed those exact
// bytes and the payload is a well-formed manifest. It does not decide
// whether the release is newer or for this platform; the caller does.
func VerifyAgentRelease(pinnedPEM []byte, signed []byte) (*AgentRelease, error) {
	public, fingerprint, err := agentReleaseKey(pinnedPEM)
	if err != nil {
		return nil, err
	}
	if len(signed) > MaxSignedAgentRelease {
		return nil, ErrAgentReleaseManifest
	}
	var envelope SignedAgentRelease
	d := json.NewDecoder(bytes.NewReader(signed))
	d.DisallowUnknownFields()
	if d.Decode(&envelope) != nil || d.Decode(new(json.RawMessage)) != io.EOF ||
		len(envelope.Payload) == 0 || len(envelope.Signature) != ed25519.SignatureSize {
		return nil, ErrAgentReleaseManifest
	}
	if envelope.KeyFingerprint != fingerprint {
		return nil, ErrAgentReleaseKey
	}
	if !ed25519.Verify(public, envelope.Payload, envelope.Signature) {
		return nil, ErrAgentReleaseSignature
	}
	var r AgentRelease
	d = json.NewDecoder(bytes.NewReader(envelope.Payload))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(json.RawMessage)) != io.EOF || !r.valid() {
		return nil, ErrAgentReleaseManifest
	}
	return &r, nil
}
