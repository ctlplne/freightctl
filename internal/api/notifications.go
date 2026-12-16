package api

import (
	"errors"
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// notificationRoutes is the one list the mux registers and the OpenAPI
// contract test compares against docs/api/notifications.openapi.json.
var notificationRoutes = []string{
	"POST /v1/tenants/{tenant}/partners/{partner}/notification-subscriptions",
	"GET /v1/tenants/{tenant}/partners/{partner}/notification-subscriptions/{subscription}",
	"POST /v1/tenants/{tenant}/partners/{partner}/notification-subscriptions/{subscription}/revoke",
	"GET /v1/tenants/{tenant}/partners/{partner}/notification-subscriptions",
}

// notificationList is the list response: the caller's subscriptions (an
// administrator's: every account's), newest first, at most 200.
type notificationList struct {
	Subscriptions []store.NotificationSubscription `json:"subscriptions"`
}

// notificationRevokeResult is the revoke response.
type notificationRevokeResult struct {
	SubscriptionID string `json:"subscription_id"`
	State          string `json:"state"`
}

// notifications serves the same store calls as notification-subscribe,
// notification-status and notification-revoke. The caller names the
// subscription id, which makes creation safely repeatable: the same id and
// definition returns the subscription, a different definition is refused.
func (s *Server) notifications(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	ctx := r.Context()
	var result any
	switch r.Pattern {
	case notificationRoutes[0]:
		var request store.NotificationSubscription
		if err = workflowInput(w, r, &request); err == nil {
			if request.ID == "" || request.State != "" || request.EndpointSHA256 != "" {
				err = store.ErrNotificationInput
			} else {
				result, err = s.Service.DB.CreateNotificationSubscription(ctx, identity, request)
			}
		}
	case notificationRoutes[1]:
		result, err = s.Service.DB.NotificationSubscriptionStatus(ctx, identity, r.PathValue("subscription"))
	case notificationRoutes[2]:
		id := r.PathValue("subscription")
		if err = s.Service.DB.RevokeNotificationSubscription(ctx, identity, id); err == nil {
			result = notificationRevokeResult{SubscriptionID: id, State: "revoked"}
		}
	case notificationRoutes[3]:
		var list []store.NotificationSubscription
		if list, err = s.Service.DB.ListNotificationSubscriptions(ctx, identity); err == nil {
			result = notificationList{Subscriptions: list}
		}
	default:
		err = store.ErrNotFound
	}
	if errors.Is(err, workflow.ErrInput) {
		err = store.ErrNotificationInput
	}
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

func notificationStatus(err error) (int, string, bool) {
	if errors.Is(err, store.ErrNotificationInput) {
		return 400, "invalid_notification_subscription", true
	}
	return 0, "", false
}
