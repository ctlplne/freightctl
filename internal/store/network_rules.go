package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/jackc/pgx/v5"
)

// Network rules (migration 207): which addresses this installation may
// connect to for its tenants. Whoever administers the database sets them,
// once for every server and worker; internal/egress applies them.

// NetworkRules is the list that counts now. Without one of its own the
// installation follows the standard (egress.Standard), and Allow shows that.
type NetworkRules struct {
	Revision int64         `json:"revision"`
	Standard bool          `json:"standard"`
	Allow    []egress.Rule `json:"allow"`
	SetBy    string        `json:"set_by,omitempty"`
	SetAt    *time.Time    `json:"set_at,omitempty"`
}

// ErrNetworkRules is a list in the database that this build cannot read. No
// connection is opened then.
var ErrNetworkRules = errors.New("the stored network rules cannot be read")

var standardRules = []egress.Rule{{Network: egress.Public}, {Network: egress.Loopback}}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func readNetworkRules(ctx context.Context, q rowQuerier) (*NetworkRules, *egress.Rules, error) {
	r := &NetworkRules{}
	var raw []byte
	err := q.QueryRow(ctx, `SELECT revision,allow,set_by,set_at FROM network_rules ORDER BY revision DESC LIMIT 1`).Scan(&r.Revision, &raw, &r.SetBy, &r.SetAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, err
	}
	if raw == nil {
		r.Standard, r.Allow = true, standardRules
		return r, egress.Standard(), nil
	}
	if err = json.Unmarshal(raw, &r.Allow); err != nil {
		return nil, nil, ErrNetworkRules
	}
	rules, err := egress.New(r.Allow)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrNetworkRules, err)
	}
	if r.Allow == nil {
		r.Allow = []egress.Rule{}
	}
	return r, rules, nil
}

// ReadNetworkRules reads the list that counts now for whoever has a database
// reference, a server's or the administrator's.
func ReadNetworkRules(ctx context.Context, path string) (*NetworkRules, *egress.Rules, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := connect(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	defer p.Close()
	return readNetworkRules(ctx, p)
}

// NetworkRules reads the list that counts now.
func (s *Store) NetworkRules(ctx context.Context) (*NetworkRules, *egress.Rules, error) {
	return readNetworkRules(ctx, s.Pool)
}

// Connecting returns a context in which connections may be opened for this
// tenant under the rules as they are at this moment. Every operation that
// contacts a partner's server asks again.
func (s *Store) Connecting(ctx context.Context, tenant string) (context.Context, error) {
	if !ValidID(tenant) {
		return nil, ErrUnauthorized
	}
	_, rules, err := s.NetworkRules(ctx)
	if err != nil {
		return nil, err
	}
	return egress.For(ctx, rules, tenant), nil
}

// Connecting is Store.Connecting within an open transaction, for its tenant.
func (t *Transaction) Connecting(ctx context.Context) (context.Context, error) {
	_, rules, err := readNetworkRules(ctx, t.Tx)
	if err != nil {
		return nil, err
	}
	return egress.For(ctx, rules, t.Scope.Tenant), nil
}

// SetNetworkRules makes a list the one that counts, replacing the named
// revision (0 for the first); nil goes back to the standard. A list that
// counts already is not set again.
func SetNetworkRules(ctx context.Context, adminPath string, allow []egress.Rule, expected int64) (rules *NetworkRules, err error) {
	if allow != nil {
		if _, err = egress.New(allow); err != nil {
			return nil, err
		}
	}
	if expected < 0 {
		return nil, ErrRevision
	}
	err = administrator(ctx, adminPath, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('freightctl:network-rules',0))`); err != nil {
			return err
		}
		now, _, err := readNetworkRules(ctx, tx)
		if err != nil && !errors.Is(err, ErrNetworkRules) {
			return err
		}
		if now == nil {
			// A list this build cannot read may still be replaced.
			now = &NetworkRules{}
			if err = tx.QueryRow(ctx, `SELECT max(revision) FROM network_rules`).Scan(&now.Revision); err != nil {
				return err
			}
		}
		wanted, _ := json.Marshal(allow)
		present, _ := json.Marshal(now.Allow)
		if now.Revision == expected+1 && (allow == nil && now.Standard || allow != nil && !now.Standard && string(wanted) == string(present)) {
			rules = now
			return nil
		}
		if now.Revision != expected {
			return ErrRevision
		}
		var list any
		if allow != nil {
			list = string(wanted)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO network_rules(revision,allow,set_by,set_at) VALUES($1,$2::jsonb,'',now())`, expected+1, list); err != nil {
			return err
		}
		rules, _, err = readNetworkRules(ctx, tx)
		return err
	})
	return rules, err
}
