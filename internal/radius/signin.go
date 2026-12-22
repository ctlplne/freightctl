// Package radius signs people in through a RADIUS server, including its
// challenge round (the "enter the code from your phone" step most RADIUS
// MFA uses). Like a front desk that phones the security office: freightctl
// passes the username and password over a locked line (RadSec: RADIUS
// inside TLS 1.3 with pinned certificates both ways), relays any question
// the office asks back to the person, and on "accept" hands out a
// short-lived account that opens only what the office's group labels
// (RADIUS Class attributes) were delegated.
package radius

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delegation"
	"github.com/ctlplne/freightctl/internal/store"
)

const (
	SignInPath    = "/v1/radius/sign-in"
	ChallengePath = "/v1/radius/sign-in/challenge"
)

var (
	ErrConfiguration      = errors.New("invalid RADIUS sign-in configuration")
	ErrInput              = errors.New("username, password or response not acceptable")
	ErrInvalidCredentials = errors.New("RADIUS server rejected the sign-in")
	ErrThrottled          = errors.New("too many failed sign-ins for this username; wait and try again")
	ErrBusy               = errors.New("too many sign-ins in progress")
	ErrChallengeUnknown   = errors.New("challenge is unknown, used or expired; start the sign-in again")
)

type Config struct {
	Schema          int               `json:"schema_version"`
	Tenant          string            `json:"tenant"`
	Partner         string            `json:"partner"`
	Address         string            `json:"address"`
	ServerName      string            `json:"server_name"`
	CAFile          string            `json:"ca_file"`
	ClientCertFile  string            `json:"client_certificate_file"`
	ClientKeyRef    string            `json:"client_key_reference"`
	NASIdentifier   string            `json:"nas_identifier,omitempty"`
	ManagerTokenRef string            `json:"manager_token_reference"`
	Roles           []delegation.Role `json:"roles"`
	AccountLifetime int               `json:"account_lifetime_seconds,omitempty"`
}

var (
	usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`)
	namePattern     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	nasPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	classPattern    = regexp.MustCompile(`^[\x21-\x7e]{1,253}$`)
)

func ParseConfig(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, 64<<10+1))
	if err != nil || len(data) > 64<<10 {
		return nil, ErrConfiguration
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var c Config
	if d.Decode(&c) != nil || d.More() {
		return nil, ErrConfiguration
	}
	if c.NASIdentifier == "" {
		c.NASIdentifier = "freightctl"
	}
	if c.AccountLifetime == 0 {
		c.AccountLifetime = 900
	}
	address, err := netip.ParseAddrPort(c.Address)
	if c.Schema != 1 || !store.ValidID(c.Tenant) || !store.ValidID(c.Partner) || err != nil || address.Port() == 0 || address.Addr().Zone() != "" ||
		address.String() != c.Address || address.Addr().IsUnspecified() || len(c.ServerName) > 253 || !namePattern.MatchString(c.ServerName) ||
		c.CAFile == "" || c.ClientCertFile == "" || c.ClientKeyRef == "" || c.ManagerTokenRef == "" || !nasPattern.MatchString(c.NASIdentifier) ||
		c.AccountLifetime < 10 || c.AccountLifetime > 86400 || delegation.ValidateRoles(c.Roles) != nil {
		return nil, ErrConfiguration
	}
	return &c, nil
}

// Guessing bounds, per username, before the server is even asked; the
// server's own lockout still applies. Challenges live two minutes and are
// single-use; after the password the server may ask at most two questions.
const (
	failureWindow  = 15 * time.Minute
	maxFailures    = 5
	maxTracked     = 10000
	challengeTTL   = 2 * time.Minute
	maxChallenges  = 1000
	maxRounds      = 3
	exchangeBudget = 15 * time.Second
)

type failures struct {
	count int
	first time.Time
}

// pending is a challenge the server asked: who it is for, the server's
// opaque State to send back, and how many answers were already given.
type pending struct {
	username string
	state    []byte
	expires  time.Time
	round    int
}

type Authenticator struct {
	cfg        *Config
	ca, cert   []byte
	key        *secure.Secret
	accts      *delegation.Provisioner
	slots      chan struct{}
	idle       chan net.Conn
	mu         sync.Mutex
	failures   map[string]*failures
	challenges map[string]*pending
	now        func() time.Time
}

func New(cfg *Config, db *store.Store) (*Authenticator, error) {
	if cfg == nil || db == nil {
		return nil, ErrConfiguration
	}
	ca, err := os.ReadFile(cfg.CAFile)
	if err != nil || len(ca) > 256<<10 || !secure.CertificatesOnlyPEM(ca) {
		return nil, ErrConfiguration
	}
	cert, err := os.ReadFile(cfg.ClientCertFile)
	if err != nil || len(cert) > 256<<10 || !secure.CertificatesOnlyPEM(cert) {
		return nil, ErrConfiguration
	}
	key, err := secure.ReadSecret(cfg.ClientKeyRef, 64<<10)
	if err != nil {
		return nil, ErrConfiguration
	}
	manager, err := delegation.ManagerScope(cfg.Tenant, cfg.Partner, cfg.ManagerTokenRef)
	if err != nil {
		key.Close()
		return nil, ErrConfiguration
	}
	return &Authenticator{cfg: cfg, ca: ca, cert: cert, key: key, slots: make(chan struct{}, 4), idle: make(chan net.Conn, 4), failures: map[string]*failures{},
		challenges: map[string]*pending{}, now: time.Now,
		accts: &delegation.Provisioner{DB: db, Manager: manager, Lifetime: time.Duration(cfg.AccountLifetime) * time.Second, Kind: "radius",
			Source: "radsec://" + cfg.ServerName + "@" + cfg.Address}}, nil
}

func (a *Authenticator) Tenant() string  { return a.cfg.Tenant }
func (a *Authenticator) Partner() string { return a.cfg.Partner }

func (a *Authenticator) throttled(name string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if f, ok := a.failures[name]; ok {
		if now.Sub(f.first) >= failureWindow {
			delete(a.failures, name)
			return false
		}
		return f.count >= maxFailures
	}
	if len(a.failures) >= maxTracked {
		for k, f := range a.failures {
			if now.Sub(f.first) >= failureWindow {
				delete(a.failures, k)
			}
		}
		return len(a.failures) >= maxTracked
	}
	return false
}

func (a *Authenticator) record(name string, failed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !failed {
		delete(a.failures, name)
		return
	}
	if f, ok := a.failures[name]; ok {
		f.count++
		return
	}
	if len(a.failures) < maxTracked {
		a.failures[name] = &failures{count: 1, first: a.now()}
	}
}

// Result is either a finished sign-in or a question from the server.
type Result struct {
	Challenge *Challenge
	SignIn    *SignIn
}

// Challenge carries the one-time token the person answers with and the
// server's prompt, reduced to plain printable text.
type Challenge struct {
	Token   string
	Prompt  string
	Expires time.Time
}

type SignIn struct {
	Credential  *secure.Secret
	Scope       store.Scope
	AccountID   string
	Permissions []string
	Root        string
	Key         string
}

func validSecret(b []byte) bool {
	return len(b) > 0 && len(b) <= 128 && bytes.IndexByte(b, 0) < 0
}

// SignIn sends the username and password. key must be unique per attempt.
func (a *Authenticator) SignIn(ctx context.Context, username string, password []byte, key string) (*Result, error) {
	if !usernamePattern.MatchString(username) || !validSecret(password) {
		return nil, ErrInput
	}
	return a.exchange(ctx, username, password, nil, 0, key)
}

// Answer sends the person's reply to a challenge. The token is consumed
// whatever the outcome, so it can never be replayed.
func (a *Authenticator) Answer(ctx context.Context, token string, response []byte, key string) (*Result, error) {
	if len(token) != 64 || !validSecret(response) {
		return nil, ErrInput
	}
	id := secure.Digest([]byte(token))
	a.mu.Lock()
	p := a.challenges[id]
	delete(a.challenges, id)
	a.mu.Unlock()
	if p == nil || !a.now().Before(p.expires) {
		return nil, ErrChallengeUnknown
	}
	return a.exchange(ctx, p.username, response, p.state, p.round, key)
}

func (a *Authenticator) exchange(ctx context.Context, username string, password, state []byte, round int, key string) (*Result, error) {
	name := strings.ToLower(username)
	if a.throttled(name) {
		return nil, ErrThrottled
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		return nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeBudget)
	defer cancel()
	reply, err := a.ask(ctx, username, password, state)
	if err != nil {
		return nil, err
	}
	switch reply.code {
	case codeAccessReject:
		a.record(name, true)
		return nil, ErrInvalidCredentials
	case codeAccessChallenge:
		state, err := nextQuestion(reply, round)
		if err != nil {
			a.record(name, true)
			return nil, err
		}
		return a.remember(username, state, round+1, prompt(reply.values(attrReplyMessage)))
	}
	a.record(name, false)
	groups, err := classes(reply)
	if err != nil {
		return nil, err
	}
	perms, root, err := delegation.Delegate(a.cfg.Roles, groups)
	if err != nil {
		a.accts.Disable(ctx, username, key)
		return nil, err
	}
	credential, id, err := a.accts.Provision(ctx, username, a.accts.Label(username, username), perms, root, key)
	if err != nil {
		return nil, err
	}
	return &Result{SignIn: &SignIn{Credential: credential, Scope: store.Scope{Tenant: a.cfg.Tenant, Partner: a.cfg.Partner, TokenHash: secure.Digest(credential.Bytes)},
		AccountID: id, Permissions: perms, Root: root, Key: key}}, nil
}

// nextQuestion accepts an Access-Challenge only with exactly one State and
// while fewer than maxRounds questions have been asked: a malformed
// question, or a server that keeps asking, ends the attempt as a failure
// rather than looping.
func nextQuestion(reply *packet, round int) ([]byte, error) {
	states := reply.values(attrState)
	if len(states) != 1 {
		return nil, ErrServer
	}
	if round+1 >= maxRounds {
		return nil, ErrInvalidCredentials
	}
	return states[0], nil
}

// classes reads the Access-Accept's Class attributes as group names. Only
// printable, space-free ASCII and at most 64 of them are accepted, so a
// server cannot smuggle separators or control bytes into role matching.
func classes(reply *packet) ([]string, error) {
	values := reply.values(attrClass)
	if len(values) > 64 {
		return nil, ErrServer
	}
	groups := make([]string, 0, len(values))
	for _, class := range values {
		if !classPattern.Match(class) {
			return nil, ErrServer
		}
		groups = append(groups, string(class))
	}
	return groups, nil
}

// prompt joins Reply-Message text and keeps only printable ASCII, so a
// server cannot inject markup or control characters into the page.
func prompt(parts [][]byte) string {
	var b strings.Builder
	for _, part := range parts {
		for _, c := range part {
			if c >= 0x20 && c <= 0x7e && b.Len() < 256 {
				b.WriteByte(c)
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func (a *Authenticator) remember(username string, state []byte, round int, text string) (*Result, error) {
	raw, err := secure.RADIUSRandom(32)
	if err != nil {
		return nil, ErrServer
	}
	token := strings.ToLower(hexString(raw))
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.challenges) >= maxChallenges {
		for k, p := range a.challenges {
			if !now.Before(p.expires) {
				delete(a.challenges, k)
			}
		}
		if len(a.challenges) >= maxChallenges {
			return nil, ErrBusy
		}
	}
	expires := now.Add(challengeTTL)
	a.challenges[secure.Digest([]byte(token))] = &pending{username: username, state: append([]byte(nil), state...), expires: expires, round: round}
	return &Result{Challenge: &Challenge{Token: token, Prompt: text, Expires: expires}}, nil
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[2*i], out[2*i+1] = digits[c>>4], digits[c&15]
	}
	return string(out)
}

// ask performs one Access-Request over a fresh RadSec connection.
func (a *Authenticator) ask(ctx context.Context, username string, password, state []byte) (*packet, error) {
	random, err := secure.RADIUSRandom(17)
	if err != nil {
		return nil, ErrServer
	}
	identifier, authenticator := random[0], random[1:]
	hidden, err := secure.RADIUSHidePassword(radsecSecret, authenticator, password)
	if err != nil {
		return nil, ErrInput
	}
	attrs := []attribute{{attrUserName, []byte(username)}, {attrUserPassword, hidden}, {attrNASIdentifier, []byte(a.cfg.NASIdentifier)}}
	if state != nil {
		attrs = append(attrs, attribute{attrState, state})
	}
	request, err := encodeRequest(identifier, authenticator, attrs)
	if err != nil {
		return nil, err
	}
	var reply *packet
	admission.Elsewhere(ctx, func() { reply, err = a.converse(ctx, request, identifier, authenticator) })
	return reply, err
}

// converse sends one request to the server and reads its reply.
func (a *Authenticator) converse(ctx context.Context, request []byte, identifier byte, authenticator []byte) (*packet, error) {
	// RadSec connections are long-lived (RFC 6614 section 2.1): a finished
	// exchange hands its connection back to a pool no larger than the work
	// slots, so freightctl never holds more than four connections however
	// many sign-ins arrive. Stock FreeRADIUS keeps a closed client socket
	// until its idle timeout and caps each client (16 by default), so a new
	// connection per step would let a burst of junk sign-ins lock everyone
	// out. A pooled connection the server has since dropped fails before any
	// reply byte; that one exchange is sent once more on a fresh connection.
	for fresh := false; ; fresh = true {
		conn, reused, err := a.connection(ctx, fresh)
		if err != nil {
			return nil, ErrServer
		}
		reply, answered, err := roundTrip(ctx, conn, request, identifier, authenticator)
		if err == nil {
			a.release(conn)
			return reply, nil
		}
		conn.Close()
		if !reused || answered {
			return nil, err
		}
	}
}

func (a *Authenticator) connection(ctx context.Context, fresh bool) (net.Conn, bool, error) {
	if !fresh {
		select {
		case conn := <-a.idle:
			return conn, true, nil
		default:
		}
	}
	conn, err := secure.DialRadSec(ctx, a.cfg.Address, a.cfg.ServerName, a.ca, a.cert, a.key)
	return conn, false, err
}

func (a *Authenticator) release(conn net.Conn) {
	if conn.SetDeadline(time.Time{}) != nil {
		conn.Close()
		return
	}
	select {
	case a.idle <- conn:
	default:
		conn.Close()
	}
}

// roundTrip sends one request and reads its reply. answered reports
// whether any reply byte arrived, which makes a failure final.
func roundTrip(ctx context.Context, conn net.Conn, request []byte, identifier byte, authenticator []byte) (*packet, bool, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(request); err != nil {
		return nil, false, ErrServer
	}
	data, answered, err := readPacket(conn)
	if err != nil {
		return nil, answered, err
	}
	p, err := decodeReply(data, identifier, authenticator)
	return p, true, err
}
