// Package ldap signs people in with their directory username and password.
// Like a club door checking a member list: freightctl asks the directory
// (over TLS, as a read-only service account) which entry matches the name,
// asks the directory to check the password by binding as that entry, reads
// which groups list the entry, and hands out a short-lived account that opens
// only what those groups were delegated.
package ldap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delegation"
	"github.com/ctlplne/freightctl/internal/store"
)

const SignInPath = "/v1/ldap/sign-in"

var (
	ErrConfiguration = errors.New("invalid LDAP sign-in configuration")
	ErrDirectory     = errors.New("directory refused the request or is unavailable")
	ErrThrottled     = errors.New("too many failed sign-ins for this username; wait and try again")
	ErrBusy          = errors.New("too many sign-ins in progress")
	ErrInput         = errors.New("username or password not acceptable")
)

type Config struct {
	Schema            int               `json:"schema_version"`
	Tenant            string            `json:"tenant"`
	Partner           string            `json:"partner"`
	URL               string            `json:"url"`
	CAFile            string            `json:"ca_file,omitempty"`
	BindDN            string            `json:"bind_dn"`
	BindPasswordRef   string            `json:"bind_password_reference"`
	UserBaseDN        string            `json:"user_base_dn"`
	UserObjectClass   string            `json:"user_object_class,omitempty"`
	UsernameAttribute string            `json:"username_attribute,omitempty"`
	IDAttribute       string            `json:"id_attribute,omitempty"`
	NameAttribute     string            `json:"name_attribute,omitempty"`
	GroupBaseDN       string            `json:"group_base_dn"`
	GroupObjectClass  string            `json:"group_object_class,omitempty"`
	GroupMemberAttr   string            `json:"group_member_attribute,omitempty"`
	GroupNameAttr     string            `json:"group_name_attribute,omitempty"`
	ManagerTokenRef   string            `json:"manager_token_reference"`
	Roles             []delegation.Role `json:"roles"`
	AccountLifetime   int               `json:"account_lifetime_seconds,omitempty"`
}

var (
	attributePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	usernamePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`)
)

func validDN(dn string) bool {
	return dn != "" && len(dn) <= 1024 && strings.IndexFunc(dn, unicode.IsControl) < 0 && strings.TrimSpace(dn) == dn
}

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
	defaults := []struct {
		field *string
		value string
	}{{&c.UserObjectClass, "inetOrgPerson"}, {&c.UsernameAttribute, "uid"}, {&c.IDAttribute, "entryUUID"}, {&c.NameAttribute, "mail"},
		{&c.GroupObjectClass, "groupOfNames"}, {&c.GroupMemberAttr, "member"}, {&c.GroupNameAttr, "cn"}}
	for _, x := range defaults {
		if *x.field == "" {
			*x.field = x.value
		}
		if !attributePattern.MatchString(*x.field) {
			return nil, ErrConfiguration
		}
	}
	if c.AccountLifetime == 0 {
		c.AccountLifetime = 900
	}
	u, err := url.Parse(c.URL)
	if c.Schema != 1 || !store.ValidID(c.Tenant) || !store.ValidID(c.Partner) || err != nil || u.Scheme != "ldaps" || u.Hostname() == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil ||
		!validDN(c.BindDN) || !validDN(c.UserBaseDN) || !validDN(c.GroupBaseDN) || c.BindPasswordRef == "" || c.ManagerTokenRef == "" ||
		c.AccountLifetime < 10 || c.AccountLifetime > 86400 || delegation.ValidateRoles(c.Roles) != nil {
		return nil, ErrConfiguration
	}
	return &c, nil
}

// failureWindow and maxFailures bound password guessing per username before
// the directory is even asked; the directory's own lockout still applies.
const (
	failureWindow = 15 * time.Minute
	maxFailures   = 5
	maxTracked    = 10000
)

type failures struct {
	count int
	first time.Time
}

type Authenticator struct {
	cfg      *Config
	ca       []byte
	bindPW   *secure.Secret
	accts    *delegation.Provisioner
	slots    chan struct{}
	mu       sync.Mutex
	failures map[string]*failures
	now      func() time.Time
}

func New(cfg *Config, db *store.Store) (*Authenticator, error) {
	if cfg == nil || db == nil {
		return nil, ErrConfiguration
	}
	var ca []byte
	if cfg.CAFile != "" {
		var err error
		if ca, err = os.ReadFile(cfg.CAFile); err != nil || len(ca) > 256<<10 {
			return nil, ErrConfiguration
		}
	}
	bindPW, err := secure.ReadSecret(cfg.BindPasswordRef, 1024)
	if err != nil || len(bindPW.Bytes) == 0 {
		return nil, ErrConfiguration
	}
	manager, err := delegation.ManagerScope(cfg.Tenant, cfg.Partner, cfg.ManagerTokenRef)
	if err != nil {
		bindPW.Close()
		return nil, ErrConfiguration
	}
	return &Authenticator{cfg: cfg, ca: ca, bindPW: bindPW, slots: make(chan struct{}, 4), failures: map[string]*failures{}, now: time.Now,
		accts: &delegation.Provisioner{DB: db, Manager: manager, Lifetime: time.Duration(cfg.AccountLifetime) * time.Second, Kind: "ldap", Source: cfg.URL}}, nil
}

func (a *Authenticator) Tenant() string  { return a.cfg.Tenant }
func (a *Authenticator) Partner() string { return a.cfg.Partner }

// throttled reports whether the username is locked out, pruning expired
// records. A full table refuses new names rather than forgetting old ones.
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

type SignIn struct {
	Credential  *secure.Secret
	Scope       store.Scope
	AccountID   string
	Permissions []string
	Root        string
	Key         string
}

func single(e Entry, attr string) (string, bool) {
	v := e.Attrs[strings.ToLower(attr)]
	if len(v) != 1 || v[0] == "" || len(v[0]) > 255 {
		return "", false
	}
	return v[0], true
}

// lookUp has the whole conversation with the directory: it finds the person,
// checks the password and reads the groups.
func (a *Authenticator) lookUp(ctx context.Context, name, username string, password []byte) (*Entry, []string, error) {
	conn, err := Dial(ctx, a.cfg.URL, a.ca)
	if err != nil {
		return nil, nil, ErrDirectory
	}
	defer conn.Close()
	if conn.Bind(ctx, a.cfg.BindDN, a.bindPW.Bytes) != nil {
		return nil, nil, ErrDirectory
	}
	people, err := conn.Search(ctx, a.cfg.UserBaseDN, And(Equal("objectClass", a.cfg.UserObjectClass), Equal(a.cfg.UsernameAttribute, username)),
		[]string{a.cfg.IDAttribute, a.cfg.NameAttribute}, 2)
	switch {
	case errors.Is(err, ErrTooMany) || (err == nil && len(people) != 1):
		// Unknown and ambiguous names answer like a wrong password, so the
		// sign-in form does not reveal who exists.
		a.record(name, true)
		return nil, nil, ErrInvalidCredentials
	case err != nil:
		return nil, nil, ErrDirectory
	}
	person := people[0]
	if _, ok := single(person, a.cfg.IDAttribute); !ok || !validDN(person.DN) {
		return nil, nil, ErrDirectory
	}
	if err = conn.Bind(ctx, person.DN, password); errors.Is(err, ErrInvalidCredentials) {
		a.record(name, true)
		return nil, nil, ErrInvalidCredentials
	} else if err != nil {
		return nil, nil, ErrDirectory
	}
	a.record(name, false)
	// Group membership is read with the service account, not the person's
	// own rights, so a directory ACL cannot hide a membership from the check.
	if conn.Bind(ctx, a.cfg.BindDN, a.bindPW.Bytes) != nil {
		return nil, nil, ErrDirectory
	}
	entries, err := conn.Search(ctx, a.cfg.GroupBaseDN, And(Equal("objectClass", a.cfg.GroupObjectClass), Equal(a.cfg.GroupMemberAttr, person.DN)),
		[]string{a.cfg.GroupNameAttr}, 256)
	if err != nil {
		return nil, nil, ErrDirectory
	}
	var groups []string
	for _, g := range entries {
		groups = append(groups, g.Attrs[strings.ToLower(a.cfg.GroupNameAttr)]...)
	}
	return &person, groups, nil
}

// SignIn checks the password with the directory and provisions the person's
// delegated account. key must be unique per attempt.
func (a *Authenticator) SignIn(ctx context.Context, username string, password []byte, key string) (*SignIn, error) {
	if !usernamePattern.MatchString(username) || len(password) == 0 || len(password) > 512 || bytes.IndexByte(password, 0) >= 0 {
		return nil, ErrInput
	}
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
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var person *Entry
	var groups []string
	var err error
	admission.Elsewhere(ctx, func() { person, groups, err = a.lookUp(ctx, name, username, password) })
	if err != nil {
		return nil, err
	}
	subject, _ := single(*person, a.cfg.IDAttribute)
	perms, root, err := delegation.Delegate(a.cfg.Roles, groups)
	if err != nil {
		a.accts.Disable(ctx, subject, key)
		return nil, err
	}
	display, _ := single(*person, a.cfg.NameAttribute)
	credential, id, err := a.accts.Provision(ctx, subject, a.accts.Label(display, subject), perms, root, key)
	if err != nil {
		return nil, err
	}
	return &SignIn{Credential: credential, Scope: store.Scope{Tenant: a.cfg.Tenant, Partner: a.cfg.Partner, TokenHash: secure.Digest(credential.Bytes)},
		AccountID: id, Permissions: perms, Root: root, Key: key}, nil
}
