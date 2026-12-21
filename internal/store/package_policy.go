package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// PackageApprovalPolicy is a partner's rule for guest packages
// (189_package_second_approver.sql): how many different approvers each new
// package needs, 1 or 2, like a vault that opens with one key or only with
// two keys held by two people. Revision 0 means no account manager has set
// it, and one approver is needed.
type PackageApprovalPolicy struct {
	Revision  int64 `json:"revision"`
	Approvers int   `json:"approvers"`
}

// PackageApprovalPolicyInput changes the rule. ExpectedRevision names the
// revision the account manager reviewed.
type PackageApprovalPolicyInput struct {
	ExpectedRevision int64 `json:"expected_revision"`
	Approvers        int   `json:"approvers"`
}

type PackageApprovalPolicyResult struct {
	Policy   PackageApprovalPolicy `json:"policy"`
	Replayed bool                  `json:"replayed"`
}

// packageApprovers is how many approvers the rule in force demands.
func (t *Transaction) packageApprovers(ctx context.Context) (int, error) {
	var n int
	err := t.Tx.QueryRow(ctx, `SELECT (freightctl_package_approval_policy($1,$2)->>'approvers')::integer`, t.Scope.Tenant, t.Scope.Partner).Scan(&n)
	return n, err
}

func (t *Transaction) packageApprovalPolicy(ctx context.Context, revision int64) (*PackageApprovalPolicy, error) {
	p := &PackageApprovalPolicy{}
	var err error
	if revision < 0 {
		err = t.Tx.QueryRow(ctx, `SELECT (q->>'revision')::bigint,(q->>'approvers')::integer FROM freightctl_package_approval_policy($1,$2) q`, t.Scope.Tenant, t.Scope.Partner).
			Scan(&p.Revision, &p.Approvers)
	} else {
		err = t.Tx.QueryRow(ctx, `SELECT revision,approvers FROM package_approval_policies WHERE revision=$1`, revision).Scan(&p.Revision, &p.Approvers)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

// PackageApprovalPolicy reads the partner's rule. Anyone in the partner may
// read it: a sender needs it to know how many approvers to name.
func (s *Store) PackageApprovalPolicy(ctx context.Context, scope Scope) (*PackageApprovalPolicy, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	p, err := t.packageApprovalPolicy(ctx, -1)
	if err != nil {
		return nil, err
	}
	return p, t.Tx.Commit(ctx)
}

// SetPackageApprovalPolicy records the next revision of the rule. Only an
// account manager may, naming the revision they reviewed. The same key and
// request answer the change it first made. A change binds new proposals at
// once; packages already proposed keep their approvers, and one that names
// fewer than the new rule demands can no longer be approved or opened.
func (s *Store) SetPackageApprovalPolicy(ctx context.Context, scope Scope, key string, in PackageApprovalPolicyInput) (*PackageApprovalPolicyResult, error) {
	if !ValidBrowserOperationKey(key) || in.ExpectedRevision < 0 || in.Approvers != 1 && in.Approvers != 2 {
		return nil, ErrPackagePolicyInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("package-approval-policy.v1\x00" + strconv.FormatInt(in.ExpectedRevision, 10) + "\x00" + strconv.Itoa(in.Approvers)))
	var prior string
	var revision int64
	err = t.Tx.QueryRow(ctx, `SELECT request_hash,revision FROM package_approval_policy_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &revision)
	if err == nil {
		if prior != meaning {
			return nil, ErrConflict
		}
		p, err := t.packageApprovalPolicy(ctx, revision)
		if err != nil {
			return nil, err
		}
		return &PackageApprovalPolicyResult{Policy: *p, Replayed: true}, t.Tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	// The same lock the database guard takes: proposals read the rule only
	// after this change commits or rolls back.
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":package-approval-policy"); err != nil {
		return nil, err
	}
	current, err := t.packageApprovalPolicy(ctx, -1)
	if err != nil {
		return nil, err
	}
	if current.Revision != in.ExpectedRevision {
		return nil, ErrRevision
	}
	next := PackageApprovalPolicy{Revision: current.Revision + 1, Approvers: in.Approvers}
	event, err := t.Append(ctx, "PackageApprovalPolicyChanged", t.Scope.Partner, map[string]any{"revision": next.Revision, "approvers": next.Approvers})
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO package_approval_policies(tenant_id,partner_id,revision,approvers,actor_id,event_id) VALUES($1,$2,$3,$4,$5,$6)`,
		t.Scope.Tenant, t.Scope.Partner, next.Revision, next.Approvers, t.Actor, event); err != nil {
		return nil, constraintError(err)
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO package_approval_policy_commands(tenant_id,partner_id,actor_id,request_key,request_hash,revision,event_id) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, next.Revision, event); err != nil {
		return nil, constraintError(err)
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return &PackageApprovalPolicyResult{Policy: next}, t.Tx.Commit(ctx)
}
