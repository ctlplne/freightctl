package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// outboundDispatchRoutes pairs each outbound dispatch policy, review and
// delivery route with its action. The mux registers exactly these, and the
// contract test compares the patterns against
// docs/api/outbound-dispatch.openapi.json.
var outboundDispatchRoutes = []struct{ pattern, action string }{
	{"GET /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-policy", "policy"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-policy", "policy-change"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/outbound-deliveries", "deliveries"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/outbound-deliveries/{delivery}", "delivery"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/outbound-deliveries/{delivery}/acknowledgements", "acknowledgements"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-deliveries/{delivery}/approve", "delivery-approve"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-deliveries/{delivery}/cancel", "delivery-cancel"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-deliveries/{delivery}/release", "delivery-release"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-deliveries/{delivery}/retry", "delivery-retry"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews/preview", "preview"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews", "list"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews", "propose"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews/{review}", "status"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews/{review}/approve", "approve"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews/{review}/reject", "reject"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews/{review}/withdraw", "withdraw"},
}

// deliveryChanged answers a delivery decision with
// the delivery's state and revision after it, never its definition: the
// stored delivery names the server's key files, which a caller has no need
// to see.
type deliveryChanged struct {
	ID       string `json:"id"`
	State    string `json:"state"`
	Revision int64  `json:"revision"`
	Replayed bool   `json:"replayed"`
}

// dispatchAcknowledgements lists the PeSIT acknowledgements a delivery
// received, oldest first; none is an empty list.
type dispatchAcknowledgements struct {
	Acknowledgements []store.PeSITMessage `json:"acknowledgements"`
}

func (s *Server) outboundApproval(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		identity, err := scope(r)
		if err != nil {
			failure(w, err)
			return
		}
		service := &delivery.Service{Custody: s.Service}
		var out any
		switch action {
		case "policy":
			out, err = service.DispatchPolicy(r.Context(), identity)
		case "policy-change":
			var x delivery.DispatchPolicyChange
			if err = workflowInput(w, r, &x); err == nil {
				out, err = service.ChangeDispatchPolicy(r.Context(), identity, r.Header.Get("Idempotency-Key"), x)
			}
		case "deliveries":
			// The caller's own direct deliveries, a page at a time, as
			// delivery-list prints them.
			limit := 50
			if text := r.URL.Query().Get("limit"); text != "" {
				limit, err = strconv.Atoi(text)
			}
			if err == nil {
				out, err = service.DeliveriesInState(r.Context(), identity, r.URL.Query().Get("after"), r.URL.Query().Get("state"), limit)
			} else {
				err = delivery.ErrInput
			}
		case "delivery":
			out, err = service.DispatchDelivery(r.Context(), identity, r.PathValue("delivery"))
		case "acknowledgements":
			// A PeSIT delivery's end-to-end acknowledgements: what the
			// partner said about the file, never a change to its state.
			var acks []store.PeSITMessage
			if acks, err = service.PeSITAcknowledgements(r.Context(), identity, r.PathValue("delivery")); err == nil {
				if acks == nil {
					acks = []store.PeSITMessage{}
				}
				out = dispatchAcknowledgements{Acknowledgements: acks}
			}
		case "delivery-approve", "delivery-cancel", "delivery-release", "delivery-retry":
			// Queue (approve) or cancel one delivery exactly as the CLI's
			// delivery-approve and delivery-cancel do: the same command,
			// rules and journal. Approving queues a draft for a worker,
			// which still checks dispatch approval before sending. Like
			// recalling a parcel still at the depot, cancelling stops a
			// draft, queued, retrying or staging one before anything is
			// delivered; an ambiguous one is cancelled too, which ends its
			// record without undoing what the receiver may hold; one being
			// published is refused. Releasing returns a delivery held after
			// a restore (restore-hold) to the queue; it and cancel are the
			// only ways out of that hold. Retry queues only a contracted AS2
			// replay of an uncertain synchronous send; the worker makes the
			// exact fenced POST after rechecking the contract and cutoff.
			var x delivery.DispatchDecision
			if err = workflowInput(w, r, &x); err == nil {
				var done *delivery.Result
				if done, err = service.Command(r.Context(), identity, r.PathValue("delivery"), r.Header.Get("Idempotency-Key"), strings.TrimPrefix(action, "delivery-"), x.Hash, x.Revision); err == nil {
					out = deliveryChanged{ID: done.Delivery.ID, State: done.Delivery.State, Revision: done.Delivery.Revision, Replayed: done.Replayed}
				}
			}
		case "preview":
			var x delivery.DispatchSelection
			if err = workflowInput(w, r, &x); err == nil {
				out, err = service.PreviewDispatchReview(r.Context(), identity, x)
			}
		case "propose":
			var x delivery.DispatchProposal
			if err = workflowInput(w, r, &x); err == nil {
				out, err = service.ProposeDispatchReview(r.Context(), identity, r.Header.Get("Idempotency-Key"), x)
			}
		case "status":
			out, err = service.DispatchReview(r.Context(), identity, r.PathValue("review"))
		case "list":
			limit := 50
			if text := r.URL.Query().Get("limit"); text != "" {
				limit, err = strconv.Atoi(text)
			}
			if err == nil {
				out, err = service.DispatchReviews(r.Context(), identity, r.URL.Query().Get("after"), limit)
			} else {
				err = delivery.ErrInput
			}
		default:
			var x delivery.DispatchDecision
			if err = workflowInput(w, r, &x); err == nil {
				out, err = service.DecideDispatchReview(r.Context(), identity, r.PathValue("review"), action, r.Header.Get("Idempotency-Key"), x)
			}
		}
		if errors.Is(err, delivery.ErrInput) || errors.Is(err, workflow.ErrInput) {
			fail(w, 400, "invalid_outbound_dispatch_approval")
			return
		}
		if err != nil {
			failure(w, err)
			return
		}
		respond(w, 200, out)
	}
}
