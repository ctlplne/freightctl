//go:build integration

package workflow

import (
	"context"
	"errors"
	"testing"
	"time"

	dispatch "github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// lookingOnly are all reads of policies, proposals and reviews. What they
// read does not matter here, so an unknown ID is as good as a real one.
func lookingOnly(t *testing.T) (*fixture, *dispatch.Service, map[string]func(context.Context) error) {
	t.Helper()
	f, s, _, reviewer := outboundFixture(t)
	d, _ := directDispatch(t, f, s, "looked-at", true)
	_, review, _ := proposeDispatch(t, f, s, d, reviewer.ID, "looked-at-review")
	absent := func(err error) error {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	return f, s, map[string]func(context.Context) error{
		"delivery policy":    func(ctx context.Context) error { _, err := s.DispatchPolicy(ctx, f.scope); return err },
		"delivery to review": func(ctx context.Context) error { _, err := s.DispatchDelivery(ctx, f.scope, d.ID); return err },
		"delivery review":    func(ctx context.Context) error { _, err := s.DispatchReview(ctx, f.scope, review.ID); return err },
		"delivery reviews":   func(ctx context.Context) error { _, err := s.DispatchReviews(ctx, f.scope, "", 50); return err },
		"onboarding policy":  func(ctx context.Context) error { _, err := f.s.OnboardingApprovalPolicy(ctx, f.scope); return err },
		"onboarding approval": func(ctx context.Context) error {
			_, err := f.s.OnboardingApprovalStatus(ctx, f.scope, d.ID)
			return absent(err)
		},
		"onboarding approvals": func(ctx context.Context) error {
			_, err := f.s.ListOnboardingApprovals(ctx, f.scope, "", 50)
			return err
		},
		"task proposal": func(ctx context.Context) error {
			_, err := f.s.ProcessingProposal(ctx, f.scope, d.ID)
			return absent(err)
		},
		"task proposals": func(ctx context.Context) error { _, err := f.s.ProcessingProposals(ctx, f.scope, "", 50); return err },
		"task review": func(ctx context.Context) error {
			_, err := f.s.ProcessingReview(ctx, f.scope, d.ID)
			return absent(err)
		},
		"task reviews": func(ctx context.Context) error { _, err := f.s.ProcessingReviews(ctx, f.scope, "", 50); return err },
	}
}

// TestLookingAtApprovalsHoldsNobodyUp: a received message keeps the accounts
// as they are until it is stored, and meanwhile everybody can look at
// policies, proposals and reviews. Before, looking took the accounts for
// itself, so the two kept each other waiting. Somebody who changes accounts
// is still waited for: nobody sees half a change.
func TestLookingAtApprovalsHoldsNobodyUp(t *testing.T) {
	f, delivery, looks := lookingOnly(t)
	message, err := f.s.Custody.DB.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer message.Tx.Rollback(f.ctx)
	if err = message.ConnectionAuthorityFence(f.ctx); err != nil {
		t.Fatal(err)
	}
	for what, look := range looks {
		ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
		err := look(ctx)
		cancel()
		if err != nil {
			t.Errorf("%s while a message is being received: %v", what, err)
		}
	}
	// Whoever decides still needs the accounts alone, and so waits.
	id := f.file.ID
	for what, decide := range map[string]func(context.Context) error{
		"delivery review": func(ctx context.Context) error {
			_, err := delivery.DecideDispatchReview(ctx, f.scope, id, "approve", "decide", dispatch.DispatchDecision{Hash: f.file.SHA256, Revision: 1})
			return err
		},
		"onboarding approval": func(ctx context.Context) error {
			_, err := f.s.DecideOnboardingApproval(ctx, f.scope, id, "approve", "decide", Decision{Hash: f.file.SHA256, Revision: 1})
			return err
		},
		"task proposal": func(ctx context.Context) error {
			_, err := f.s.DecideProcessingProposal(ctx, f.scope, id, "decide", "reject", Decision{Hash: f.file.SHA256, Revision: 1})
			return err
		},
		"task review": func(ctx context.Context) error {
			_, err := f.s.DecideProcessingReview(ctx, f.scope, id, "decide", "approve", Decision{Hash: f.file.SHA256, Revision: 1})
			return err
		},
	} {
		ctx, cancel := context.WithTimeout(f.ctx, 300*time.Millisecond)
		err := decide(ctx)
		if ctx.Err() == nil {
			t.Errorf("deciding a %s did not wait for a message being received: %v", what, err)
		}
		cancel()
	}
	if err = message.Tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}

	for what, look := range looks {
		change, err := f.s.Custody.DB.BeginApproval(f.ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		seen := make(chan error, 1)
		go func() { seen <- look(f.ctx) }()
		select {
		case err = <-seen:
			t.Errorf("%s did not wait for an account change: %v", what, err)
			seen <- err
		case <-time.After(300 * time.Millisecond):
		}
		if err = change.Tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err = <-seen; err != nil {
			t.Errorf("%s after an account change: %v", what, err)
		}
	}
}
