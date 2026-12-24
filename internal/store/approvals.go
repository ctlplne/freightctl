package store

import (
	"context"
	"github.com/jackc/pgx/v5"
)

// ApprovalPolicyBinding is an immutable revision and its administrator-set rule.
// The policy's resource type supplies its scope; the binding grants no authority.
type ApprovalPolicyBinding struct {
	Revision int64  `json:"revision"`
	Mode     string `json:"mode"`
}

// BeginApproval orders account authority before policy/review locks. It grants
// no manager, payload or private-record access; callers still require roles.
func (s *Store) BeginApproval(ctx context.Context, scope Scope) (*Transaction, error) {
	return s.beginAuthenticated(ctx, scope, pgx.TxOptions{}, accountsAlone)
}

// BeginApprovalReading is BeginApproval for whoever only looks at policies,
// proposals and reviews. Accounts stay as they are until it ends, as with
// BeginApproval, but any number may look at once, and nobody who looks holds
// up a delivery or a received message: like visitors in a reading room, whom
// only the person rearranging the shelves keeps waiting. A transaction that
// decides something must use BeginApproval: asking for the accounts alone
// after sharing them can leave two of them waiting for each other.
func (s *Store) BeginApprovalReading(ctx context.Context, scope Scope) (*Transaction, error) {
	return s.beginAuthenticated(ctx, scope, pgx.TxOptions{}, accountsShared)
}
