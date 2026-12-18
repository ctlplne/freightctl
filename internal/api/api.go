// Package api exposes the same custody service to ordinary HTTPS clients.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctlplne/freightctl/internal/assistance"
	"github.com/ctlplne/freightctl/internal/audit"
	"github.com/ctlplne/freightctl/internal/browser"
	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/ldap"
	"github.com/ctlplne/freightctl/internal/metrics"
	"github.com/ctlplne/freightctl/internal/oidc"
	"github.com/ctlplne/freightctl/internal/otlp"
	"github.com/ctlplne/freightctl/internal/radius"
	"github.com/ctlplne/freightctl/internal/saml"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/tracecontext"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/ctlplne/freightctl/internal/workflow"
)

type Server struct {
	routes                 []string
	Service                *custody.Service
	slots                  chan struct{}
	Audit                  *audit.Service
	auditSlots             chan struct{}
	Assistance             *assistance.Service
	Checks                 *checks.Service
	BrowserSessionLifetime time.Duration
	readySlot              chan struct{}
	metrics                *metrics.Registry
	metricsDigest          string
	certificateNotAfter    time.Time
	metricsSlot            chan struct{}
	lastReady              atomic.Int32
	log                    *slog.Logger
	spans                  *otlp.Exporter
	mfaKey                 *secure.MFAKey
	shareSlots             chan struct{}
	formSlots              chan struct{}
	uploadSlots            chan struct{}
	downloadSlots          chan struct{}
	laneMu                 sync.Mutex
	lanes                  map[string]int
	oidc                   *oidc.Handler
	oidcExchange           *oidc.Exchanger
	exchangeSlots          chan struct{}
	ldap                   *ldap.Authenticator
	radius                 *radius.Authenticator
	saml                   *saml.Handler
}

// Options is trusted deployment configuration from the serve command.
type Options struct {
	AssistanceEnabled      bool
	BrowserSessionLifetime time.Duration
	// MetricsTokenDigest is the SHA-256 hex of the scrape bearer token. Empty
	// leaves GET /metrics disabled (404).
	MetricsTokenDigest string
	// CertificateNotAfter is when the HTTPS certificate this server presents
	// stops being valid. Zero omits its metrics gauge.
	CertificateNotAfter time.Time
	// Logger receives one structured line per request. Nil discards them.
	Logger *slog.Logger
	// Spans, when set, receives one finished span per admitted request.
	Spans *otlp.Exporter
	// MFAKey opens sealed TOTP seeds. Nil leaves enrollment unavailable and
	// makes sign-in for an account with MFA on fail closed (503).
	MFAKey *secure.MFAKey
	// OIDC, when set, enables directory sign-in at /v1/oidc/start and
	// /v1/oidc/callback. Nil answers both with 404.
	OIDC *oidc.Handler
	// OIDCExchange, when set, enables the agent token exchange at
	// /v1/oidc/token-exchange. Nil answers it with 404.
	OIDCExchange *oidc.Exchanger
	// LDAP, when set, enables directory password sign-in at
	// /v1/ldap/sign-in. Nil answers it with 404.
	LDAP *ldap.Authenticator
	// RADIUS, when set, enables RadSec password and challenge sign-in at
	// /v1/radius/sign-in and /v1/radius/sign-in/challenge. Nil answers 404.
	RADIUS *radius.Authenticator
	// SAML, when set, enables SAML 2.0 sign-in at /v1/saml/start, the
	// assertion consumer at /v1/saml/acs and SP metadata at
	// /v1/saml/metadata. Nil answers all three with 404.
	SAML *saml.Handler
}

func New(service *custody.Service, audits *audit.Service, enableAssistance ...bool) http.Handler {
	enabled := len(enableAssistance) == 1 && enableAssistance[0]
	return NewWithBrowserLifetime(service, audits, enabled, 10*time.Minute)
}

// The lifetime is trusted deployment configuration, never a login body field.
func NewWithBrowserLifetime(service *custody.Service, audits *audit.Service, enabled bool, lifetime time.Duration) http.Handler {
	return NewWithOptions(service, audits, Options{AssistanceEnabled: enabled, BrowserSessionLifetime: lifetime})
}

func NewWithOptions(service *custody.Service, audits *audit.Service, o Options) http.Handler {
	_, h := newServer(service, audits, o)
	return h
}

// newServer builds the server and its handler. The *Server is nil when the
// configuration is refused; the handler then answers 503 for everything.
func newServer(service *custody.Service, audits *audit.Service, o Options) (*Server, http.Handler) {
	enabled, lifetime := o.AssistanceEnabled, o.BrowserSessionLifetime
	if o.MetricsTokenDigest != "" && !validDigest(o.MetricsTokenDigest) {
		return nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fail(w, 503, "metrics_configuration_invalid") })
	}
	if lifetime < time.Second || lifetime > 10*time.Minute || lifetime%time.Second != 0 {
		return nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fail(w, 503, "browser_session_configuration_invalid") })
	}
	s := &Server{Service: service, Audit: audits, slots: make(chan struct{}, 8), auditSlots: make(chan struct{}, 1), readySlot: make(chan struct{}, 1), BrowserSessionLifetime: lifetime,
		metrics: metrics.New(), metricsDigest: o.MetricsTokenDigest, certificateNotAfter: o.CertificateNotAfter, metricsSlot: make(chan struct{}, 1), log: o.Logger, spans: o.Spans, mfaKey: o.MFAKey, shareSlots: make(chan struct{}, 8), formSlots: make(chan struct{}, 4), uploadSlots: make(chan struct{}, uploadBodySlots), downloadSlots: make(chan struct{}, downloadRangeSlots), lanes: map[string]int{}, oidc: o.OIDC, oidcExchange: o.OIDCExchange, exchangeSlots: make(chan struct{}, 4), ldap: o.LDAP, radius: o.RADIUS, saml: o.SAML}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	s.lastReady.Store(-1)
	s.Assistance = &assistance.Service{DB: service.DB, Enabled: enabled}
	s.Checks = &checks.Service{Custody: service}
	// Every pattern is recorded as it is registered, so the published route
	// index is checked against what this server actually serves.
	m := routeMux{ServeMux: http.NewServeMux(), patterns: &s.routes}
	m.HandleFunc("GET /{$}", browser.Serve)
	m.HandleFunc("GET /assets/", browser.Serve)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"process-running","transfer_readiness":"not-qualified"}`)
	})
	m.HandleFunc("GET /readyz", s.readiness)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/attention", s.attention)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/attention/metrics", s.attentionMetrics)
	m.Handle("POST /v1/tenants/{tenant}/partners/{partner}/mcp", s.mcpHandler())
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/checks/{file}/processing-contracts", s.checks)
	for _, pattern := range []string{
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-output-policies",
		"GET /v1/tenants/{tenant}/partners/{partner}/processing-output-policies",
		"GET /v1/tenants/{tenant}/partners/{partner}/processing-output-policies/{policy}/{version}",
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-output-policies/{policy}/{version}/revoke",
	} {
		m.HandleFunc(pattern, s.outputPolicies)
	}
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onward/previews", s.onward)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onward/runs", s.onward)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onward/receipts", s.onward)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onward/status", s.onward)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onward/work", s.onward)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onward/reconcile", s.onward)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/files", s.upload)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/artifact-ingress/previews", s.ingressDescriptor)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/files/{file}", s.download)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/exchange-endpoints/commands", s.exchangeEndpointCommand)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/exchange-endpoints", s.exchangeEndpoints)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/exchange-endpoints/{endpoint}", s.exchangeEndpoint)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/exchange-endpoints/{endpoint}/incoming", s.incomingExchanges)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/exchanges", s.offerExchange)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/exchange-copies", s.copyExchange)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/exchange-traces/previews", s.exchangeTrace)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/exchange-closures", s.closeExchange)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/exchange-sources/{file}", s.exchangeSource)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/inputs/{input}/exchange-source", s.collection("exchange-source"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/outgoing-exchanges", s.outgoingExchanges)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/outgoing-exchanges/{exchange}", s.outgoingExchange)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/exchanges/{exchange}", s.inspectExchange)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/exchanges/{exchange}/file", s.downloadExchange)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/exchanges/{exchange}/integrity-report", s.recordExchangeIntegrityReport)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/exchanges/{exchange}/integrity-report", s.inspectExchangeIntegrityReport)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/exchanges/{exchange}/integrity-read/{read}/file", s.downloadExchangeForIntegrityReport)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/exchanges/{exchange}/integrity-read/{read}/selection", s.selectExchangeIntegrityRead)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/events", s.events)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans", s.onboarding)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-plans", s.onboarding)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans/{plan}", s.onboarding)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans/{plan}/probes", s.onboardingProbe)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-probes", s.onboardingProbe)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-exchange-review", s.onboardingExchangeReview)

	for _, action := range []string{"approve", "cancel", "work"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-observations/{observation}/"+action, s.onboardingObservationAction(action))
	}
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-observations/preview", s.onboardingObservationAction("preview"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-observations", s.onboardingObservationAction("propose"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-observations/{observation}", s.onboardingObservationAction("status"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans/{plan}/observations", s.onboardingObservationAction("list"))
	for _, action := range []string{"approve", "cancel", "execute"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-handoffs/{handoff}/"+action, s.onboardingHandoffAction(action))
	}
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-handoffs/preview", s.onboardingHandoffAction("preview"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-handoffs", s.onboardingHandoffAction("propose"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-handoffs/{handoff}", s.onboardingHandoffAction("status"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans/{plan}/handoffs", s.onboardingHandoffAction("list"))
	for _, action := range []string{"approve", "activate", "suspend", "revoke"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-releases/{release}/"+action, s.onboardingReleaseAction(action))
	}

	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-schedule-workflows", s.schedule("workflows"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collection-connections", s.collection("connections"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/connections/provisioning/commands", s.connectionProvisionCommand)
	for _, choice := range []string{"sources", "recipients", "assignments"} {
		m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/connections/provisioning/"+choice, s.connectionProvisionChoices(choice))
	}
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collection-workflows", s.collection("workflows"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/preview", s.collection("preview"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections", s.collection("start"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections", s.collection("list"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}", s.collection("status"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/preview", s.collectionRouting("preview"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/preview", s.collectionHandoff("preview"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs", s.collectionHandoff("history"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/receipts/{receipt}/result", s.collectionHandoff("receipt"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/proposals", s.collectionHandoff("propose"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/{handoff}", s.collectionHandoff("status"))
	for _, action := range []string{"approve", "cancel", "execute"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/{handoff}/"+action, s.collectionHandoff(action))
	}
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/inputs/{input}/preview", s.collectionRouting("input-preview"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/proposals", s.collectionRouting("propose"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing", s.collectionRouting("history"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/current", s.collectionRouting("current"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/receipts/{receipt}/result", s.collectionRouting("receipt"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/{routing}/details", s.collectionRouting("details"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/{routing}", s.collectionRouting("status"))
	for _, action := range []string{"approve", "revoke", "withdraw"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/{routing}/"+action, s.collectionRouting(action))
	}
	for _, action := range []string{"work", "refresh", "cancel"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/"+action, s.collection(action))
	}
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-schedules/preview", s.schedule("preview"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-schedules/drafts", s.schedule("draft"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-schedules", s.schedule("list"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-schedules/{schedule}/{version}", s.schedule("status"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-schedules/{schedule}/history", s.schedule("history"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-schedule-occurrences/{occurrence}", s.schedule("occurrence"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/workflow-schedule-arrivals/{occurrence}", s.scheduleArrival("status"))
	for _, action := range []string{"probe", "admit", "cancel"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-schedule-arrivals/{occurrence}/"+action, s.scheduleArrival(action))
	}
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-schedules/{schedule}/{version}/tick", s.schedule("tick"))
	for _, action := range []string{"activate", "suspend", "revoke"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/workflow-schedules/{schedule}/{version}/"+action, s.schedule(action))
	}
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-policy", s.outboundApproval("policy"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-policy", s.outboundApproval("policy-change"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/outbound-deliveries/{delivery}", s.outboundApproval("delivery"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/outbound-deliveries/{delivery}/acknowledgements", s.outboundApproval("acknowledgements"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews/preview", s.outboundApproval("preview"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews", s.outboundApproval("list"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews", s.outboundApproval("propose"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews/{review}", s.outboundApproval("status"))
	for _, action := range []string{"approve", "reject", "withdraw"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/outbound-dispatch-reviews/{review}/"+action, s.outboundApproval(action))
	}
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-approval-policy", s.onboardingApproval("policy"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-approval-policy", s.onboardingApproval("policy-change"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-approval-reviews/preview", s.onboardingApproval("preview"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-approval-reviews", s.onboardingApproval("propose"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-approval-reviews", s.onboardingApproval("list"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-approval-reviews/{review}", s.onboardingApproval("status"))
	for _, action := range []string{"approve", "reject", "withdraw"} {
		m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-approval-reviews/{review}/"+action, s.onboardingApproval(action))
	}
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-releases/preview", s.onboardingReleaseAction("preview"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-releases", s.onboardingReleaseAction("propose"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-releases/{release}", s.onboardingReleaseAction("status"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans/{plan}/releases", s.onboardingReleaseAction("list"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-releases/{release}/production-preview", s.onboardingReleaseAction("production-preview"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-production", s.onboardingReleaseAction("production-start"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-production/{production}", s.onboardingReleaseAction("production-status"))
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-releases/{release}/runs", s.onboardingReleaseAction("production-list"))
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-tests/preview", s.onboardingTestPreview)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-tests", s.onboardingTests)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-tests/{test}", s.onboardingTests)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-tests/{test}/review", s.onboardingTestReview)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans/{plan}/tests", s.onboardingTests)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/onboarding-probes/{probe}", s.onboardingProbe)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/onboarding-probes/{probe}/work", s.onboardingProbe)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/custody/reconcile", s.reconcile)
	for _, route := range retentionRoutes {
		m.HandleFunc(route, s.retention)
	}
	for _, route := range notificationRoutes {
		m.HandleFunc(route, s.notifications)
	}
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/audit/export", s.exportAudit)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/audit/history/search", s.searchAuditHistory)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/audit/activity/report", s.activityReport)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/audit/activity/export", s.activityReportExport)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/audit/activity/definitions", s.createActivityReportDefinition)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/audit/activity/definitions", s.listActivityReportDefinitions)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/audit/activity/definitions/{definition}", s.getActivityReportDefinition)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/audit/activity/definitions/{definition}/export", s.exportActivityReportDefinition)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/audit/activity/schedules", s.createActivityReportSchedule)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/audit/activity/schedules", s.listActivityReportSchedules)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/audit/activity/schedules/{schedule}", s.getActivityReportSchedule)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/audit/activity/schedules/{schedule}/{action}", s.setActivityReportScheduleState)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/audit/activity/schedules/{schedule}/result", s.getActivityReportScheduleResult)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/identity", s.identity)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/accounts", s.accounts)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/accounts/{account}", s.accounts)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/accounts/commands", s.accounts)
	for _, pattern := range agentRoutes {
		m.HandleFunc(pattern, s.agents)
	}
	m.HandleFunc(agentEnrollRoutes[0], s.claimAgentEnrollment)
	for _, pattern := range shareRoutes {
		m.HandleFunc(pattern, s.shares)
	}
	m.HandleFunc(sharedRoutes[0], s.admitShare)
	m.HandleFunc(sharedRoutes[1], s.streamShare)
	for _, pattern := range packageRoutes {
		m.HandleFunc(pattern, s.packages)
	}
	m.HandleFunc(packagedRoutes[0], s.packageContents)
	m.HandleFunc(packagedRoutes[1], s.admitPackageMember)
	m.HandleFunc(packagedRoutes[2], s.streamPackageMember)
	for _, pattern := range guestRoutes {
		m.HandleFunc(pattern, s.guests)
	}
	m.HandleFunc(invitationRoutes[0], s.redeemInvitation)
	for _, pattern := range guestRegistrationRoutes {
		m.HandleFunc(pattern, s.guestRegistrations)
	}
	m.HandleFunc(guestRegistrationPublicRoutes[0], s.viewGuestRegistration)
	m.HandleFunc(guestRegistrationPublicRoutes[1], s.submitGuestRegistration)
	m.HandleFunc(guestRegistrationPublicRoutes[2], s.guestRegistrationStatus)
	for _, pattern := range brandingRoutes {
		m.HandleFunc(pattern, s.branding)
	}
	for _, pattern := range accountTemplateRoutes {
		m.HandleFunc(pattern, s.accountTemplates)
	}
	for _, pattern := range partnerConfigRoutes {
		m.HandleFunc(pattern, s.partnerConfiguration)
	}
	for _, pattern := range accountGroupRoutes {
		m.HandleFunc(pattern, s.accountGroups)
	}
	for _, pattern := range sftpAliasRoutes {
		m.HandleFunc(pattern, s.sftpAliases)
	}
	for _, pattern := range accountInactivityRoutes {
		m.HandleFunc(pattern, s.accountInactivity)
	}
	for _, pattern := range attentionDigestRoutes {
		m.HandleFunc(pattern, s.attentionDigests)
	}
	for _, pattern := range migrationWaveRoutes {
		m.HandleFunc(pattern, s.migrationWaves)
	}
	for _, pattern := range accountNoticeRoutes {
		m.HandleFunc(pattern, s.accountNotices)
	}
	m.HandleFunc(brandingPublicRoutes[0], s.publicBranding)
	m.HandleFunc(brandingPublicRoutes[1], s.publicBrandingLogo)
	for _, pattern := range formRoutes {
		m.HandleFunc(pattern, s.forms)
	}
	m.HandleFunc(formPublicRoutes[0], s.viewForm)
	m.HandleFunc(formPublicRoutes[1], s.submitForm)
	m.HandleFunc(formPublicRoutes[2], s.uploadFormFile)
	for _, pattern := range mfaRoutes {
		m.HandleFunc(pattern, s.mfa)
	}
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/partner-directory", s.partners)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/partner-directory", s.partners)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/browser-session", s.createBrowserSession)
	m.HandleFunc("GET /v1/browser/session", s.currentBrowserSession)
	m.HandleFunc("POST /v1/browser/logout", s.logoutBrowser)
	m.HandleFunc("GET "+oidc.StartPath, s.oidcStart)
	m.HandleFunc("GET "+oidc.CallbackPath, s.oidcCallback)
	m.HandleFunc("POST "+oidc.ExchangePath, s.oidcTokenExchange)
	m.HandleFunc("GET "+saml.StartPath, s.samlStart)
	m.HandleFunc("POST "+saml.ACSPath, s.samlACS)
	m.HandleFunc("GET "+saml.MetadataPath, s.samlMetadata)
	m.HandleFunc("POST "+ldap.SignInPath, s.ldapSignIn)
	m.HandleFunc("POST "+radius.SignInPath, s.radiusSignIn)
	m.HandleFunc("POST "+radius.ChallengePath, s.radiusChallenge)
	for _, pattern := range []string{
		"GET /v1/tenants/{tenant}/partners/{partner}/intake-policy",
		"POST /v1/tenants/{tenant}/partners/{partner}/intake-policy",
		"POST /v1/tenants/{tenant}/partners/{partner}/intake-policy/revoke",
		"GET /v1/tenants/{tenant}/partners/{partner}/checks/{file}",
		"GET /v1/tenants/{tenant}/partners/{partner}/checks",
		"GET /v1/tenants/{tenant}/partners/{partner}/scanners/{scanner}/{version}",
		"POST /v1/tenants/{tenant}/partners/{partner}/scanners/{scanner}/{version}/revoke",
		"POST /v1/tenants/{tenant}/partners/{partner}/pgp-keys",
		"GET /v1/tenants/{tenant}/partners/{partner}/pgp-keys/{key}/{version}",
		"POST /v1/tenants/{tenant}/partners/{partner}/pgp-keys/{key}/{version}/revoke",
		"PUT /v1/tenants/{tenant}/partners/{partner}/checks/{file}/signature",
		"GET /v1/tenants/{tenant}/partners/{partner}/checks/{file}/signature",
		"POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/run",
		"POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/recover",
		"POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/release",
		"POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/recheck-preview",
		"POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/projection-preview",
		"POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/projections",
		"GET /v1/tenants/{tenant}/partners/{partner}/projections/{projection}",
		"POST /v1/tenants/{tenant}/partners/{partner}/projections/{projection}/decide",
		"POST /v1/tenants/{tenant}/partners/{partner}/projections/{projection}/start",
		"POST /v1/tenants/{tenant}/partners/{partner}/projections/{projection}/work",
		"POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/rechecks",
		"GET /v1/tenants/{tenant}/partners/{partner}/checks/{file}/rechecks",
		"GET /v1/tenants/{tenant}/partners/{partner}/rechecks/{recheck}",
		"POST /v1/tenants/{tenant}/partners/{partner}/rechecks/{recheck}/decide",
		"POST /v1/tenants/{tenant}/partners/{partner}/rechecks/{recheck}/copy",
	} {
		m.HandleFunc(pattern, s.checks)
	}
	for _, pattern := range []string{
		"GET /v1/tenants/{tenant}/partners/{partner}/ai/profiles/{profile}/{version}",
		"POST /v1/tenants/{tenant}/partners/{partner}/ai/jobs",
		"GET /v1/tenants/{tenant}/partners/{partner}/ai/jobs/{job}",
		"POST /v1/tenants/{tenant}/partners/{partner}/ai/jobs/{job}/approve",
		"POST /v1/tenants/{tenant}/partners/{partner}/ai/jobs/{job}/generate",
		"POST /v1/tenants/{tenant}/partners/{partner}/ai/jobs/{job}/adopt",
		"GET /v1/tenants/{tenant}/partners/{partner}/ai/jobs/{job}/evidence/{event}",
	} {
		m.HandleFunc(pattern, s.assistance)
	}
	for _, pattern := range []string{
		"POST /v1/tenants/{tenant}/partners/{partner}/workflows/validate",
		"POST /v1/tenants/{tenant}/partners/{partner}/workflows/drafts",
		"GET /v1/tenants/{tenant}/partners/{partner}/workflows/{workflow}/{version}",
		"POST /v1/tenants/{tenant}/partners/{partner}/workflows/{workflow}/{version}/approve",
		"POST /v1/tenants/{tenant}/partners/{partner}/workflows/{workflow}/{version}/revoke",
		"GET /v1/tenants/{tenant}/partners/{partner}/workflows/{workflow}/{version}/diff",
		"GET /v1/tenants/{tenant}/partners/{partner}/connections/{connection}/{version}",
		"POST /v1/tenants/{tenant}/partners/{partner}/connections/{connection}/{version}/revoke",
		"POST /v1/tenants/{tenant}/partners/{partner}/workflow-runs",
		"POST /v1/tenants/{tenant}/partners/{partner}/workflow-runs/preview",
		"GET /v1/tenants/{tenant}/partners/{partner}/workflow-runs/{run}",
		"POST /v1/tenants/{tenant}/partners/{partner}/workflow-runs/{run}/work",
		"POST /v1/tenants/{tenant}/partners/{partner}/workflow-runs/{run}/refresh",
		"POST /v1/tenants/{tenant}/partners/{partner}/workflow-runs/{run}/cancel",
	} {
		m.HandleFunc(pattern, s.workflow)
	}
	for _, pattern := range []string{
		"GET /v1/tenants/{tenant}/partners/{partner}/processing-workflows",
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-reviews",
		"GET /v1/tenants/{tenant}/partners/{partner}/processing-reviews",
		"GET /v1/tenants/{tenant}/partners/{partner}/processing-reviews/{review}",
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-reviews/{review}/approve",
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-reviews/{review}/reject",
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-reviews/{review}/withdraw",
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-reviews/{review}/adopt",
	} {
		m.HandleFunc(pattern, s.processingReviews)
	}
	for _, pattern := range []string{
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-proposals",
		"GET /v1/tenants/{tenant}/partners/{partner}/processing-proposals",
		"GET /v1/tenants/{tenant}/partners/{partner}/processing-proposals/{proposal}",
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-proposals/{proposal}/adopt",
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-proposals/{proposal}/reject",
		"POST /v1/tenants/{tenant}/partners/{partner}/processing-proposals/{proposal}/withdraw",
	} {
		m.HandleFunc(pattern, s.processingProposals)
	}
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/namespace/commands", s.pathCommand)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/namespace/receipts", s.namespaceReceipt)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/namespace/stat", s.statPath)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/namespace/entries", s.listPath)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/namespace/search", s.searchPath)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/namespace/properties", s.namespaceProperties)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/namespace/file", s.downloadPath)
	m.HandleFunc("PUT /v1/tenants/{tenant}/partners/{partner}/namespace/file", s.uploadPath)
	m.HandleFunc("/v1/tenants/{tenant}/partners/{partner}/dav/{path...}", s.davRead)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/uploads", s.createUpload)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/uploads", s.listUploads)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/uploads/{upload}", s.uploadStatus)
	m.HandleFunc("PATCH /v1/tenants/{tenant}/partners/{partner}/uploads/{upload}", s.appendUpload)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/uploads/{upload}/complete", s.completeUpload)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/uploads/{upload}/abort", s.abortUpload)
	for _, method := range []string{"HEAD", "PATCH", "OPTIONS"} {
		m.HandleFunc(method+" /v1/tenants/{tenant}/partners/{partner}/tus/uploads/{upload}", s.tusCheckpoint)
	}
	// /metrics is answered before the mux, on its own capacity slot.
	s.routes = append(s.routes, "GET /metrics")
	return s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.TLS == nil {
			s.reject(r, "tls_required")
			fail(w, http.StatusBadRequest, "tls_required")
			return
		}
		// Scrapes have their own slot so a saturated server can still say so.
		if r.URL.Path == "/metrics" {
			s.serveMetrics(w, r)
			return
		}
		// Upload bodies and ranged file reads move at WAN speed and may run
		// as parallel lanes; each waits in its own bounded pool so they never
		// starve the ordinary control API of its slots.
		slots, busy := s.slots, "capacity_busy"
		if uploadBodyRequest(r) {
			slots, busy = s.uploadSlots, "upload_capacity_busy"
		} else if downloadRangeRequest(r) {
			slots, busy = s.downloadSlots, "download_capacity_busy"
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			s.reject(r, busy)
			if slots != s.slots {
				w.Header().Set("Retry-After", "1")
			}
			fail(w, http.StatusServiceUnavailable, busy)
			return
		}
		// The caller's traceparent is untrusted: only a strictly valid one is
		// continued, and only as a log correlation label.
		r = r.WithContext(tracecontext.With(r.Context(), tracecontext.Start(r.Header.Get("traceparent"))))
		if s.spans != nil {
			// Outbound work done for this request (a delivery attempt, a
			// collection read) is exported as its child CLIENT span.
			r = r.WithContext(tracecontext.WithRecorder(r.Context(), func(f tracecontext.Finished) {
				s.spans.Offer(otlp.Span{TraceID: f.TraceID, SpanID: f.SpanID, ParentID: f.ParentID, Kind: otlp.KindClient, Name: f.Name, Failed: f.Failed, Start: f.Start, End: f.End})
			}))
		}
		started, recorder, routed, id := time.Now(), &statusRecorder{ResponseWriter: w}, r, secure.NewID()
		w.Header().Set("X-Request-Id", id)
		defer func() {
			elapsed := time.Since(started)
			s.metrics.Observe(routed.Pattern, r.Method, recorder.Status(), elapsed)
			s.logRequest(r.Context(), id, routed.Pattern, r.Method, recorder.Status(), elapsed)
			if span, ok := tracecontext.From(r.Context()); ok && s.spans != nil {
				s.spans.Offer(otlp.Span{TraceID: span.TraceID, SpanID: span.SpanID, ParentID: span.ParentID, Route: metrics.Route(routed.Pattern),
					Method: metrics.Method(r.Method), Status: recorder.Status(), Start: started, End: started.Add(elapsed)})
			}
		}()
		w = recorder
		if !prepareDAVRequest(w, r) {
			return
		}
		effective, ok := prepareTusRequest(w, r)
		if !ok {
			return
		}
		request, ok := s.authenticateBrowser(w, effective)
		if ok {
			routed = request
			m.ServeHTTP(w, request)
		}
	})
}
func (s *Server) exportAudit(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	select {
	case s.auditSlots <- struct{}{}:
		defer func() { <-s.auditSlots }()
	default:
		fail(w, 503, "audit_capacity_busy")
		return
	}
	if s.Audit == nil {
		failure(w, audit.ErrUnconfigured)
		return
	}
	envelope, err := s.Audit.Export(r.Context(), identity)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="audit-snapshot.json"`)
	respond(w, 200, envelope)
}
func (s *Server) reconcile(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	report, err := s.Service.Reconcile(r.Context(), identity)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, report)
}
func scope(r *http.Request) (store.Scope, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		if proof, ok := r.Context().Value(browserContextKey{}).(browserProof); ok {
			return proof.Scope, nil
		}
	}
	if len(h) != 71 || !strings.HasPrefix(h, "Bearer ") {
		return store.Scope{}, store.ErrUnauthorized
	}
	for _, c := range h[7:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return store.Scope{}, store.ErrUnauthorized
		}
	}
	b := []byte(h[7:])
	defer secure.Clear(b)
	return store.Scope{Tenant: r.PathValue("tenant"), Partner: r.PathValue("partner"), TokenHash: secure.Digest(b)}, nil
}
func respond(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, code int, message string) {
	respond(w, code, map[string]string{"error": message})
}
func failure(w http.ResponseWriter, err error) {
	code, message := errorStatus(err)
	fail(w, code, message)
}

// Native browser download navigation receives a readable refusal page. API
// callers retain the exact JSON status contract and no error becomes a file.
func requestFailure(w http.ResponseWriter, r *http.Request, err error) {
	if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") && (strings.HasSuffix(r.URL.Path, "/namespace/file") || strings.Contains(r.URL.Path, "/files/") || strings.Contains(r.URL.Path, "/exchanges/") && strings.HasSuffix(r.URL.Path, "/file")) {
		code, message := errorStatus(err)
		browser.DownloadError(w, code, message)
		return
	}
	failure(w, err)
}

func errorStatus(err error) (int, string) {
	if code, message, ok := retentionStatus(err); ok {
		return code, message
	}
	if code, message, ok := notificationStatus(err); ok {
		return code, message
	}
	if code, message, ok := mfaStatus(err); ok {
		return code, message
	}
	if code, message, ok := formStatus(err); ok {
		return code, message
	}
	if code, message, ok := guestStatus(err); ok {
		return code, message
	}
	if code, message, ok := registrationStatus(err); ok {
		return code, message
	}
	if code, message, ok := brandingStatus(err); ok {
		return code, message
	}
	if code, message, ok := templateStatus(err); ok {
		return code, message
	}
	if code, message, ok := partnerConfigStatus(err); ok {
		return code, message
	}
	if code, message, ok := groupStatus(err); ok {
		return code, message
	}
	if code, message, ok := inactivityStatus(err); ok {
		return code, message
	}
	if code, message, ok := digestStatus(err); ok {
		return code, message
	}
	if code, message, ok := migrationWaveStatus(err); ok {
		return code, message
	}
	if code, message, ok := noticeStatus(err); ok {
		return code, message
	}
	if code, message, ok := agentStatus(err); ok {
		return code, message
	}
	if code, message, ok := packageStatus(err); ok {
		return code, message
	}
	if code, message, ok := shareStatus(err); ok {
		return code, message
	}
	switch {
	case errors.Is(err, store.ErrCommitUnconfirmed):
		// The database may hold the change; only a retry with the same
		// idempotency key can say. It is never reported as done.
		return 503, "commit_outcome_unknown_retry_same_key"
	case errors.Is(err, store.ErrExchangeInput):
		return 400, "invalid_artifact_exchange_contract"
	case errors.Is(err, custody.ErrExchangeConfiguration):
		return 503, "artifact_exchange_unavailable"
	case errors.Is(err, store.ErrOnboardingInput):
		return 400, "invalid_onboarding_command"
	case errors.Is(err, store.ErrPartnerInput):
		return 400, "invalid_partner_command"
	case errors.Is(err, store.ErrPartnerExists):
		return 409, "partner_exists"
	case errors.Is(err, store.ErrAccountInput):
		return 400, "invalid_account_command"
	case errors.Is(err, vpath.ErrPath):
		return 400, "invalid_virtual_path"
	case errors.Is(err, store.ErrForbidden):
		return 403, "permission_denied"
	case errors.Is(err, store.ErrRevision):
		return 409, "revision_conflict"
	case errors.Is(err, store.ErrExists):
		return 409, "path_exists"
	case errors.Is(err, store.ErrSearchQuery):
		return 400, "invalid_search_query"
	case errors.Is(err, store.ErrSchedule):
		return 409, "schedule_authority_or_deadline_required"
	case errors.Is(err, store.ErrArrival):
		return 409, "arrival_authority_or_probe_required"
	case errors.Is(err, store.ErrCollection):
		return 409, "collection_authority_input_or_lease_required"
	case errors.Is(err, workflow.ErrRouting):
		return 409, "workflow_routing_decision_required"
	case errors.Is(err, store.ErrDispatchApproval):
		return 409, "dispatch_approval_required"
	case errors.Is(err, store.ErrState):
		return 409, "operation_state_conflict"
	case errors.Is(err, store.ErrLimit):
		return 413, "evidence_bound_exceeded"
	case errors.Is(err, store.ErrIsolation):
		return 503, "database_isolation_unavailable"
	case errors.Is(err, audit.ErrUnconfigured):
		return 503, "audit_signing_unconfigured"
	case errors.Is(err, store.ErrUnauthorized):
		return 401, "unauthorized"
	case errors.Is(err, store.ErrNotFound):
		return 404, "not_found"
	case errors.Is(err, store.ErrConflict):
		return 409, "idempotency_conflict"
	case errors.Is(err, custody.ErrStorageIdentity):
		return 409, "storage_identity_mismatch"
	case errors.Is(err, custody.ErrStorageStale):
		return 503, "storage_reopened_retry"
	case errors.Is(err, custody.ErrInput):
		return 400, "invalid_upload_contract"
	case errors.Is(err, custody.ErrIntegrity):
		return 422, "integrity_mismatch"
	case errors.Is(err, custody.ErrCapacity):
		return 507, "storage_quota_reached"
	case errors.Is(err, custody.ErrStorageFull):
		return 507, "storage_full"
	default:
		return 503, "operation_unavailable"
	}
}
func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	n, err := strconv.ParseInt(r.Header.Get("X-File-Size"), 10, 64)
	if err != nil {
		failure(w, custody.ErrInput)
		return
	}
	if r.ContentLength >= 0 && r.ContentLength != n {
		failure(w, custody.ErrInput)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.Service.MaxFile+1)
	f, replay, err := s.Service.Accept(r.Context(), identity, r.Header.Get("Idempotency-Key"), n, r.Header.Get("X-Content-SHA256"), r.Body)
	if err != nil {
		failure(w, err)
		return
	}
	status := http.StatusCreated
	if replay {
		status = http.StatusOK
	}
	respond(w, status, map[string]any{"file": f, "replayed": replay, "acceptance": custody.Acceptance(f)})
}
func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		requestFailure(w, r, err)
		return
	}
	f, data, err := s.Service.OpenFileReader(r.Context(), identity, r.PathValue("file"))
	if err != nil {
		requestFailure(w, r, err)
		return
	}
	defer data.Close()
	// A ranged read is one lane of an accelerated download: one credential
	// may hold at most eight at once, so it cannot take every lane from
	// other readers. Whole-file reads keep the ordinary path.
	if downloadRangeRequest(r) {
		release, ok := s.takeLane("download|" + identity.TokenHash + "|" + identity.BrowserSessionHash)
		if !ok {
			w.Header().Set("Retry-After", "1")
			fail(w, http.StatusServiceUnavailable, "download_lanes_busy")
			return
		}
		defer release()
	}
	// Ranges use the same verified descriptor, with current authority and intake
	// release checks before each bounded read, including during a long response.
	serveArtifactRevision(w, r, f, data, `attachment; filename="`+f.ID+`"`)
}
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	events, err := s.Service.DB.Events(r.Context(), identity)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, map[string]any{"events": events, "limit": 100})
}
