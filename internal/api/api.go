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

	"github.com/ctlplne/freightctl/internal/admission"
	"github.com/ctlplne/freightctl/internal/assistance"
	"github.com/ctlplne/freightctl/internal/audit"
	"github.com/ctlplne/freightctl/internal/browser"
	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/ldap"
	"github.com/ctlplne/freightctl/internal/metrics"
	"github.com/ctlplne/freightctl/internal/notify"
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
	door                   *admission.Door // who is inside
	turns                  admission.Pool  // who is being worked for
	Audit                  *audit.Service
	auditSlots             admission.Pool
	Assistance             *assistance.Service
	Checks                 *checks.Service
	BrowserSessionLifetime time.Duration
	readySlot              chan struct{}
	metrics                *metrics.Registry
	metricsDigest          string
	certificateNotAfter    func() time.Time
	metricsSlot            chan struct{}
	lastReady              atomic.Int32
	log                    *slog.Logger
	spans                  *otlp.Exporter
	mfaKey                 *secure.MFAKey
	passkeyOrigin          store.PasskeyOrigin
	guestTurns             admission.Pool
	guestResume            *secure.CookieSealer
	formTurns              admission.Pool
	errandTurns            admission.Pool
	longTurns              admission.Pool
	laneMu                 sync.Mutex
	lanes                  map[string]int
	oidc                   *oidc.Handler
	oidcExchange           *oidc.Exchanger
	exchangeSlots          admission.Pool
	ldap                   *ldap.Authenticator
	radius                 *radius.Authenticator
	saml                   *saml.Handler
	linkMail               *notify.LinkMail
}

// Options is trusted deployment configuration from the serve command.
type Options struct {
	AssistanceEnabled      bool
	BrowserSessionLifetime time.Duration
	// MetricsTokenDigest is the SHA-256 hex of the scrape bearer token. Empty
	// leaves GET /metrics disabled (404).
	MetricsTokenDigest string
	// CertificateNotAfter reports when the HTTPS certificate this server
	// presents stops being valid; it is asked on each scrape, so a
	// certificate reloaded without a restart is reported. Nil omits the
	// metrics gauge.
	CertificateNotAfter func() time.Time
	// Logger receives one structured line per request. Nil discards them.
	Logger *slog.Logger
	// Spans, when set, receives one finished span per admitted request.
	Spans *otlp.Exporter
	// MFAKey opens sealed TOTP seeds. Nil leaves enrollment unavailable and
	// makes sign-in for an account with MFA on fail closed (503).
	MFAKey *secure.MFAKey
	// PasskeyOrigin is the exact https origin people's browsers show for
	// this server (serve --passkey-origin), from store.NewPasskeyOrigin. The
	// zero value leaves passkeys unavailable (503 passkeys_unavailable).
	PasskeyOrigin store.PasskeyOrigin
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
	// MaxRequests is how many requests may be inside at once, most of them
	// waiting for their client's line; zero means DefaultMaxRequests.
	MaxRequests int
	// LinkMail, when set, lets a share link's creator have freightctl email
	// the link to its recipient (docs/shares.md). Nil refuses mail_to with
	// share_mail_unavailable.
	LinkMail *notify.LinkMail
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
	places := o.MaxRequests
	if places == 0 {
		places = DefaultMaxRequests
	}
	if places < MinMaxRequests || places > MaxMaxRequests {
		return nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fail(w, 503, "request_limit_configuration_invalid") })
	}
	s := &Server{Service: service, Audit: audits, door: admission.NewDoor(places), turns: admission.NewPool(turnSlots), auditSlots: admission.NewPool(1), readySlot: make(chan struct{}, 1), BrowserSessionLifetime: lifetime,
		metrics: metrics.New(), metricsDigest: o.MetricsTokenDigest, certificateNotAfter: o.CertificateNotAfter, metricsSlot: make(chan struct{}, 1), log: o.Logger, spans: o.Spans, mfaKey: o.MFAKey, passkeyOrigin: o.PasskeyOrigin, guestTurns: admission.NewPool(guestTurns), formTurns: admission.NewPool(formTurns), errandTurns: admission.NewPool(errandTurns), longTurns: admission.NewPool(longTurns), lanes: map[string]int{}, oidc: o.OIDC, linkMail: o.LinkMail, oidcExchange: o.OIDCExchange, exchangeSlots: admission.NewPool(4), ldap: o.LDAP, radius: o.RADIUS, saml: o.SAML}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	s.guestResume = newGuestResumeSealer()
	s.lastReady.Store(-1)
	s.Assistance = &assistance.Service{DB: service.DB, Enabled: enabled}
	s.Checks = &checks.Service{Custody: service}
	// Every pattern is recorded as it is registered, so the published route
	// index is checked against what this server actually serves.
	m := routeMux{ServeMux: http.NewServeMux(), patterns: &s.routes}
	m.HandleFunc(platformRoutes[0], browser.Serve)
	m.HandleFunc(platformRoutes[1], browser.Serve)
	m.HandleFunc(platformRoutes[2], func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, livenessBody)
	})
	m.HandleFunc(platformRoutes[3], s.readiness)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/attention", s.attention)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/attention/metrics", s.attentionMetrics)
	m.Handle(platformRoutes[6], s.mcpHandler())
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
	m.HandleFunc(uploadRoutes[0], s.upload)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/artifact-ingress/previews", s.ingressDescriptor)
	m.HandleFunc(uploadRoutes[1], s.download)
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
	m.HandleFunc(signInRoutes[12], s.downloadExchangeForIntegrityReport)
	m.HandleFunc(signInRoutes[13], s.selectExchangeIntegrityRead)
	m.HandleFunc(workspaceRoutes[5], s.events)
	m.HandleFunc(onboardingPlanRoutes[0], s.onboarding)
	m.HandleFunc(onboardingPlanRoutes[1], s.onboarding)
	m.HandleFunc(onboardingPlanRoutes[2], s.onboarding)
	m.HandleFunc(onboardingPlanRoutes[3], s.onboardingProbe)
	m.HandleFunc(onboardingPlanRoutes[4], s.onboardingProbe)
	m.HandleFunc(onboardingPlanRoutes[7], s.onboardingExchangeReview)

	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/connections/provisioning/commands", s.connectionProvisionCommand)
	for _, choice := range []string{"sources", "recipients", "assignments"} {
		m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/connections/provisioning/"+choice, s.connectionProvisionChoices(choice))
	}
	for _, c := range outboundDispatchRoutes {
		m.HandleFunc(c.pattern, s.outboundApproval(c.action))
	}
	for _, c := range onboardingFlowRoutes {
		switch c.kind {
		case "observation":
			m.HandleFunc(c.pattern, s.onboardingObservationAction(c.action))
		case "handoff":
			m.HandleFunc(c.pattern, s.onboardingHandoffAction(c.action))
		case "release":
			m.HandleFunc(c.pattern, s.onboardingReleaseAction(c.action))
		default:
			m.HandleFunc(c.pattern, s.onboardingApproval(c.action))
		}
	}
	for _, c := range scheduleRoutes {
		if c.kind == "arrival" {
			m.HandleFunc(c.pattern, s.scheduleArrival(c.action))
		} else {
			m.HandleFunc(c.pattern, s.schedule(c.action))
		}
	}
	for _, c := range collectionRoutes {
		switch c.kind {
		case "collection":
			m.HandleFunc(c.pattern, s.collection(c.action))
		case "routing":
			m.HandleFunc(c.pattern, s.collectionRouting(c.action))
		default:
			m.HandleFunc(c.pattern, s.collectionHandoff(c.action))
		}
	}
	m.HandleFunc(onboardingPlanRoutes[8], s.onboardingTestPreview)
	m.HandleFunc(onboardingPlanRoutes[9], s.onboardingTests)
	m.HandleFunc(onboardingPlanRoutes[10], s.onboardingTests)
	m.HandleFunc(onboardingPlanRoutes[11], s.onboardingTestReview)
	m.HandleFunc(onboardingPlanRoutes[12], s.onboardingTests)
	m.HandleFunc(onboardingPlanRoutes[5], s.onboardingProbe)
	m.HandleFunc(onboardingPlanRoutes[6], s.onboardingProbe)
	m.HandleFunc(workspaceRoutes[3], s.reconcile)
	for _, route := range retentionRoutes {
		m.HandleFunc(route, s.retention)
	}
	for _, route := range notificationRoutes {
		m.HandleFunc(route, s.notifications)
	}
	m.HandleFunc(workspaceRoutes[4], s.exportAudit)
	m.HandleFunc(workspaceRoutes[6], s.exportAuditSegment)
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
	m.HandleFunc(workspaceRoutes[2], s.identity)
	for _, pattern := range accountRoutes {
		m.HandleFunc(pattern, s.accounts)
	}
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
	for _, pattern := range sshKeyRoutes {
		m.HandleFunc(pattern, s.sshKeys)
	}
	for _, pattern := range accountInactivityRoutes {
		m.HandleFunc(pattern, s.accountInactivity)
	}
	for _, pattern := range linkGraceRoutes {
		m.HandleFunc(pattern, s.linkGrace)
	}
	for _, pattern := range attentionDigestRoutes {
		m.HandleFunc(pattern, s.attentionDigests)
	}
	for _, pattern := range migrationWaveRoutes {
		m.HandleFunc(pattern, s.migrationWaves)
	}
	for _, pattern := range partnerAutomationRoutes {
		m.HandleFunc(pattern, s.partnerAutomation)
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
	for _, route := range formPublicRoutes[3:] {
		m.HandleFunc(route, s.submissionFile)
	}
	for _, pattern := range mfaRoutes {
		m.HandleFunc(pattern, s.mfa)
	}
	for _, pattern := range passkeyRoutes {
		m.HandleFunc(pattern, s.passkeys)
	}
	m.HandleFunc(workspaceRoutes[0], s.partners)
	m.HandleFunc(workspaceRoutes[1], s.partners)
	m.HandleFunc(workspaceRoutes[7], s.partnerStorage)
	m.HandleFunc(workspaceRoutes[8], s.partnerStorage)
	m.HandleFunc(workspaceRoutes[9], s.partnerStorage)
	m.HandleFunc(signInRoutes[0], s.createBrowserSession)
	m.HandleFunc(signInRoutes[1], s.currentBrowserSession)
	m.HandleFunc(signInRoutes[2], s.logoutBrowser)
	m.HandleFunc(signInRoutes[3], s.oidcStart)
	m.HandleFunc(signInRoutes[4], s.oidcCallback)
	m.HandleFunc(signInRoutes[5], s.oidcTokenExchange)
	m.HandleFunc(signInRoutes[6], s.samlStart)
	m.HandleFunc(signInRoutes[7], s.samlACS)
	m.HandleFunc(signInRoutes[8], s.samlMetadata)
	m.HandleFunc(signInRoutes[9], s.ldapSignIn)
	m.HandleFunc(signInRoutes[10], s.radiusSignIn)
	m.HandleFunc(signInRoutes[11], s.radiusChallenge)
	m.HandleFunc(signInRoutes[14], s.signInMethods)
	for _, pattern := range append(append([]string{}, checkRoutes...),
		"POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/projection-preview",
		"POST /v1/tenants/{tenant}/partners/{partner}/checks/{file}/projections",
		"GET /v1/tenants/{tenant}/partners/{partner}/projections/{projection}",
		"POST /v1/tenants/{tenant}/partners/{partner}/projections/{projection}/decide",
		"POST /v1/tenants/{tenant}/partners/{partner}/projections/{projection}/start",
		"POST /v1/tenants/{tenant}/partners/{partner}/projections/{projection}/work",
	) {
		m.HandleFunc(pattern, s.checks)
	}
	for _, pattern := range assistanceRoutes {
		m.HandleFunc(pattern, s.assistance)
	}
	for _, pattern := range workflowRoutes {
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
	for _, pattern := range processingProposalRoutes {
		m.HandleFunc(pattern, s.processingProposals)
	}
	m.HandleFunc(namespaceRoutes[0], s.pathCommand)
	m.HandleFunc("POST /v1/tenants/{tenant}/partners/{partner}/namespace/receipts", s.namespaceReceipt)
	m.HandleFunc(namespaceRoutes[1], s.statPath)
	m.HandleFunc(namespaceRoutes[2], s.listPath)
	m.HandleFunc(namespaceRoutes[3], s.searchPath)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/namespace/properties", s.namespaceProperties)
	m.HandleFunc("GET /v1/tenants/{tenant}/partners/{partner}/namespace/revisions", s.namespaceRevisions)
	m.HandleFunc(namespaceRoutes[4], s.downloadPath)
	m.HandleFunc(namespaceRoutes[5], s.uploadPath)
	m.HandleFunc(platformRoutes[5], s.davRead)
	m.HandleFunc(uploadRoutes[3], s.createUpload)
	m.HandleFunc(uploadRoutes[2], s.listUploads)
	m.HandleFunc(uploadRoutes[4], s.uploadStatus)
	m.HandleFunc(uploadRoutes[5], s.appendUpload)
	m.HandleFunc(uploadRoutes[6], s.completeUpload)
	m.HandleFunc(uploadRoutes[7], s.abortUpload)
	for _, pattern := range uploadRoutes[8:] {
		m.HandleFunc(pattern, s.tusCheckpoint)
	}
	// /metrics is answered before the mux, on its own capacity slot.
	s.routes = append(s.routes, platformRoutes[4])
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
		// Everybody else needs a place, and a turn for the work. A probe
		// needs neither, or whoever runs the server would restart it just
		// because it is busy.
		var work *admission.Turn
		if r.URL.Path != "/healthz" && r.URL.Path != "/readyz" {
			busy := func(reason string) {
				s.reject(r, reason)
				fail(w, http.StatusServiceUnavailable, "capacity_busy")
			}
			leave, full := s.door.Enter(requestShares(s.door, r)...)
			if leave == nil {
				if full == admission.Full {
					full = "capacity_busy"
				}
				busy(full)
				return
			}
			defer leave()
			work = admission.NewTurn(s.turns)
			if !work.Take(r.Context(), turnWait) {
				busy("capacity_busy")
				return
			}
			defer work.GiveBack()
			r = r.WithContext(admission.With(r.Context(), work))
			if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
				r.Body = work.Arriving(r.Context(), r.Body, r.ContentLength)
			}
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
		started, recorder, routed, id := time.Now(), &statusRecorder{ResponseWriter: w, turn: work}, r, secure.NewID()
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
	if !s.auditTurn(w, r) {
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

// auditSegmentRequest asks for the next segment of a segmented audit
// export, exactly as the previous answer said: the first names only its
// new export ID and sequence 1; each later one names the previous
// segment's last event, the running event count and the previous
// segment's payload SHA-256.
type auditSegmentRequest struct {
	ExportID   string             `json:"export_id"`
	Sequence   int                `json:"sequence"`
	After      *store.EventCursor `json:"after"`
	PriorCount int64              `json:"prior_event_count"`
	Previous   string             `json:"previous_segment_sha256"`
}

// auditSegmentAnswer is one signed segment and what the next request
// needs: its payload digest, its last event and whether it completes the
// export.
type auditSegmentAnswer struct {
	Segment       *secure.SignedAudit `json:"segment"`
	PayloadSHA256 string              `json:"payload_sha256"`
	EventCount    int                 `json:"event_count"`
	Last          *store.EventCursor  `json:"last"`
	Complete      bool                `json:"complete"`
}

// exportAuditSegment is the HTTPS face of audit-export-segments, one
// segment per request through the same single signing slot as the whole
// snapshot export. A retry of the same request signs a fresh segment of
// the same starting point; the client keeps whichever answer it received.
func (s *Server) exportAuditSegment(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var x auditSegmentRequest
	if err = boundedControlInput(w, r, 4<<10, &x); err != nil {
		fail(w, 400, "invalid_audit_segment_request")
		return
	}
	if !s.auditTurn(w, r) {
		return
	}
	if s.Audit == nil {
		failure(w, audit.ErrUnconfigured)
		return
	}
	result, err := s.Audit.ExportSegment(r.Context(), identity, audit.SegmentRequest{ExportID: x.ExportID, Sequence: x.Sequence, After: x.After, PriorCount: x.PriorCount, Previous: x.Previous})
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, auditSegmentAnswer{Segment: result.Envelope, PayloadSHA256: result.PayloadSHA256, EventCount: result.EventCount, Last: result.Last, Complete: result.Complete})
}
func (s *Server) reconcile(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	if err = s.long(r.Context()); err != nil {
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
	if message == "capacity_busy" {
		w.Header().Set("Retry-After", "1")
	}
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
	if code, message, ok := passkeyStatus(err); ok {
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
	if code, message, ok := linkGraceStatus(err); ok {
		return code, message
	}
	if code, message, ok := digestStatus(err); ok {
		return code, message
	}
	if code, message, ok := migrationWaveStatus(err); ok {
		return code, message
	}
	if code, message, ok := partnerAutomationStatus(err); ok {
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
	case errors.Is(err, store.ErrPartnerStorageInput):
		return 400, "invalid_storage_limit"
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
	case errors.Is(err, store.ErrRestoreUnacknowledged):
		return 409, "restore_not_acknowledged"
	case errors.Is(err, audit.ErrSegmentInput):
		return 400, "invalid_audit_segment_request"
	case errors.Is(err, audit.ErrLateEvent):
		return 409, "audit_late_event"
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
	case errors.Is(err, custody.ErrUploadExpired):
		return 410, "upload_expired"
	case errors.Is(err, errBusy):
		return 503, "capacity_busy"
	case errors.Is(err, store.ErrAccountsBusy):
		return 503, "accounts_busy"
	case errors.Is(err, custody.ErrInput):
		return 400, "invalid_upload_contract"
	case errors.Is(err, custody.ErrIntegrity):
		return 422, "integrity_mismatch"
	case errors.Is(err, custody.ErrTenantCapacity):
		return 507, "tenant_storage_quota_reached"
	case errors.Is(err, custody.ErrPartnerCapacity):
		return 507, "partner_storage_quota_reached"
	case errors.Is(err, custody.ErrCapacity):
		return 507, "storage_quota_reached"
	case errors.Is(err, custody.ErrStorageFull):
		return 507, "storage_full"
	case errors.Is(err, custody.ErrCheckTooLong):
		return 503, "storage_check_too_long"
	case store.IsDatabaseFull(err):
		// PostgreSQL's data disk is full: nothing was recorded, so nothing
		// is acknowledged; the same request succeeds once space is freed.
		return 507, "database_storage_full"
	case store.IsDatabaseUnreachable(err):
		// PostgreSQL could not be reached or the connection dropped: nothing
		// after that point was recorded, and the same request works once it
		// is back. (A lost commit is answered above, with its retry key.)
		return 503, "database_unavailable"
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
	respond(w, status, fileUploadResult{File: f, Replayed: replay, Acceptance: custody.Acceptance(f)})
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

// platformRoutes are the routes the contract test compares against
// docs/api/platform.openapi.json: the workspace page and its assets,
// liveness, readiness, metrics (answered before the mux), WebDAV (any
// method) and the MCP endpoint.
var platformRoutes = []string{
	"GET /{$}",
	"GET /assets/",
	"GET /healthz",
	"GET /readyz",
	"GET /metrics",
	"/v1/tenants/{tenant}/partners/{partner}/dav/{path...}",
	"POST /v1/tenants/{tenant}/partners/{partner}/mcp",
}

// livenessBody is the whole liveness answer: the process runs, which says
// nothing about whether a transfer would complete (TestLivenessAnswerIsAHealthAnswer).
const livenessBody = `{"status":"process-running","transfer_readiness":"not-qualified"}`

// healthAnswer describes livenessBody for the contract.
type healthAnswer struct {
	Status            string `json:"status"`
	TransferReadiness string `json:"transfer_readiness"`
}

// signInRoutes are the sign-in, browser session and browser-only read
// routes the contract test compares against docs/api/sign-in.openapi.json:
// a credential or a directory, RADIUS, OIDC or SAML sign-in becomes a
// browser session cookie.
var signInRoutes = []string{
	"POST /v1/tenants/{tenant}/partners/{partner}/browser-session",
	"GET /v1/browser/session",
	"POST /v1/browser/logout",
	"GET " + oidc.StartPath,
	"GET " + oidc.CallbackPath,
	"POST " + oidc.ExchangePath,
	"GET " + saml.StartPath,
	"POST " + saml.ACSPath,
	"GET " + saml.MetadataPath,
	"POST " + ldap.SignInPath,
	"POST " + radius.SignInPath,
	"POST " + radius.ChallengePath,
	"GET /v1/tenants/{tenant}/partners/{partner}/exchanges/{exchange}/integrity-read/{read}/file",
	"GET /v1/tenants/{tenant}/partners/{partner}/exchanges/{exchange}/integrity-read/{read}/selection",
	"GET /v1/sign-in/methods",
}

// workspaceRoutes are the partner workspace routes the contract test
// compares against docs/api/partner-workspace.openapi.json: the partner
// directory with its storage limits, the caller's identity, custody reconciliation, the signed
// audit export and the caller's recent events.
var workspaceRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/partner-directory",
	"POST /v1/tenants/{tenant}/partners/{partner}/partner-directory",
	"GET /v1/tenants/{tenant}/partners/{partner}/identity",
	"GET /v1/tenants/{tenant}/partners/{partner}/custody/reconcile",
	"GET /v1/tenants/{tenant}/partners/{partner}/audit/export",
	"GET /v1/tenants/{tenant}/partners/{partner}/events",
	"POST /v1/tenants/{tenant}/partners/{partner}/audit/export/segments",
	"GET /v1/tenants/{tenant}/partners/{partner}/partner-directory/storage",
	"PUT /v1/tenants/{tenant}/partners/{partner}/partner-directory/{target}/storage-limit",
	"PUT /v1/tenants/{tenant}/partners/{partner}/partner-directory/storage-rule",
}

// eventPage answers GET …/events: the caller's newest events, at most
// Limit of them.
type eventPage struct {
	Events []store.Event `json:"events"`
	Limit  int           `json:"limit"`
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
	respond(w, 200, eventPage{Events: events, Limit: 100})
}
