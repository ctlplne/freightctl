package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/durablefs"
	"github.com/ctlplne/freightctl/internal/ftpsd"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/otlp"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/sftpd"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/tracecontext"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/ctlplne/freightctl/internal/workflow"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		switch {
		case store.IsDatabaseFull(err):
			// PostgreSQL's own text names internal files; say what to do.
			err = errors.New("the database's storage is full, so nothing was recorded: free space on the PostgreSQL data volume or add storage, then retry")
		case store.IsDatabaseUnreachable(err) && !errors.Is(err, store.ErrCommitUnconfirmed):
			// The driver's words ("conn closed", "connection refused") say
			// how, not what it means for the work.
			err = fmt.Errorf("lost the connection to PostgreSQL, so nothing after that point was recorded or done; retry once it is reachable: %w", err)
		}
		fmt.Fprintln(os.Stderr, "freightctl:", err)
		os.Exit(exitStatus(err))
	}
}
func run(args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Println("freightctl: licenses | schema-version | init | setup-plan | setup | token | enroll | emergency-access | identity | namespace | namespace-stat | namespace-list | namespace-search | namespace-properties | namespace-revisions | namespace-receipt | namespace-receipt-export | dev-cert | serve | serve-as2 | serve-as2-mdn | serve-as4 | as4-pull | serve-as4-pull | serve-oftp2 | serve-pesit | pesit-pull | reconcile | restore-hold | audit-keygen | audit-history | audit-report | audit-report-export | audit-report-definition-save | audit-report-definition-list | audit-report-definition-status | audit-report-definition-export | audit-report-schedule-create | audit-report-schedule-list | audit-report-schedule-status | audit-report-schedule-pause | audit-report-schedule-resume | audit-report-schedule-result-export | audit-report-schedule-work | attention | audit-export | audit-export-segments | ssh-host-keygen | ssh-key-enroll | ssh-key-revoke | serve-sftp | serve-ftps | serve-smtps | upload-create | upload-list | upload-status | upload-append | upload-complete | upload-abort | delivery-create | delivery-status | delivery-list | delivery-acknowledgements | delivery-receipt-export | delivery-approve | delivery-cancel | delivery-release | delivery-retry | delivery-work | worker | delivery-worker | delivery-reconcile\nPartners: partner-create | partner-export | partner-list | tenant-admin-grant | tenant-admin-revoke | tenant-admin-status\nOnboarding plans: partner-onboarding-save | partner-onboarding-list | partner-onboarding-status | partner-onboarding-probe-start | partner-onboarding-probe-list | partner-onboarding-probe-status | partner-onboarding-probe-work | partner-onboarding-exchange-review\nOnboarding tests: partner-onboarding-test-preview | partner-onboarding-test-start | partner-onboarding-test-list | partner-onboarding-test-status | partner-onboarding-test-review\nOnboarding releases: partner-onboarding-release-preview | partner-onboarding-release-propose | partner-onboarding-release-status | partner-onboarding-release-list | partner-onboarding-release-decide | partner-onboarding-production-preview | partner-onboarding-production-start | partner-onboarding-production-list | partner-onboarding-production-status\nOutbound dispatch approvals: dispatch-policy-status | dispatch-policy-set | dispatch-delivery-status | dispatch-review-preview | dispatch-review-propose | dispatch-review-list | dispatch-review-status | dispatch-review-decide\nIndependent approvals: partner-onboarding-approval-policy-status | partner-onboarding-approval-policy-set | partner-onboarding-approval-review-preview | partner-onboarding-approval-review-propose | partner-onboarding-approval-review-list | partner-onboarding-approval-review-status | partner-onboarding-approval-review-decide\nReceipt observations: partner-onboarding-observation-preview | partner-onboarding-observation-propose | partner-onboarding-observation-list | partner-onboarding-observation-status | partner-onboarding-observation-decide | partner-onboarding-observation-work\nQueued handoffs: partner-onboarding-handoff-preview | partner-onboarding-handoff-propose | partner-onboarding-handoff-list | partner-onboarding-handoff-status | partner-onboarding-handoff-decide\nArtifact exchange: exchange-trace | exchange-trace-export | exchange-integrity-report | exchange-integrity-inspect | exchange-copy | exchange-ingress-descriptor | exchange-endpoint-list | exchange-endpoint-inspect | exchange-endpoint-command | exchange-offer | exchange-incoming | exchange-inspect | exchange-download | exchange-source-inspect | exchange-close | exchange-outgoing | exchange-outgoing-inspect | as2-mdn-verify | as2-message-open | as2-message-seal | as2-outbound-prepare | as2-outbound-export | as2-mdn-export | as2-inbound-mdn-status | as2-inbound-mdn-work | as2-inbound-mdn-cancel\nMigration: migration-plan-sftpgo | migration-copy-sftp | migration-compare-sftp | migration-freeze-declare | migration-freeze-cancel | migration-freeze-list | partner-automation-status | partner-automation-pause | partner-automation-resume | migration-cutover-sftp | migration-rollback-sftp | migration-import-sftpgo-accounts | migration-translate-sftpgo-rules | migration-prepare-sftpgo-calendar | bundle-export | bundle-verify | bundle-restore | estate-files-export | estate-files-restore | demo-seed\nAccounts: account-create | account-update | account-rotate | account-revoke | account-list | account-status | account-notice-status | account-notice-set | account-notice-settings-status | account-notice-settings-set | account-notice-worker | account-stop-notices | account-export\nAccount templates: account-template-list | account-template-save | account-create-from-template | account-import\nAccount groups (a folder names one with namespace setstat group_id): account-group-list | account-group-save\nSFTP login names (set once per account): sftp-alias-list | sftp-alias-set\nAccount inactivity: account-inactivity | account-inactivity-set | account-group-inactivity | account-group-inactivity-set | account-reactivate\nLinks after sign-in: link-grace | link-grace-set\nAttention digests: attention-digest-create | attention-digest-list | attention-digest-revoke | attention-digest-worker\nDeclarative partner configuration: config-plan | config-apply\nMulti-factor sign-in: mfa-status | mfa-enroll | mfa-confirm | mfa-disable | mfa-reset | mfa-rekey\nShare links: share-create | share-list | share-status | share-recall\nGuest packages: package-create | package-list | package-status | package-approve | package-reject | package-recall | package-approval-rule | package-approval-rule-set\nRemote agents: agent-enrollment-create | agent-enrollment-withdraw | agent-list | agent-status | agent-rotate | agent-revoke | agent-job-create | agent-job-list | agent-job-status | agent-job-cancel | agent-schedule-create | agent-schedule-list | agent-schedule-status | agent-schedule-pause | agent-schedule-resume | agent-schedule-cancel | agent-enroll | agent | agent-service | agent-release-keygen | agent-release-sign\nGuest accounts: guest-delegate | guest-delegation-list | guest-delegation-withdraw | guest-invite | guest-list | guest-status | guest-reinvite | guest-recover | guest-revoke\nGuest sign-up: guest-registration-publish | guest-registration-list | guest-registration-close | guest-registration-approve | guest-registration-decline\nPartner branding: branding-status | branding-set\nSecure forms: form-publish | form-list | form-status | form-close | form-start | form-export\nConnections: connection-local-profile | connection-register | connection-provision | connection-export | connection-status | connection-revoke\nWorkflows: processing-workflow-list | onward-preview | onward-start | onward-receipt | onward-reconcile | workflow-validate | workflow-draft | workflow-export | workflow-status | workflow-diff | workflow-rollback | workflow-approve | workflow-revoke | workflow-run-preview | workflow-run | workflow-run-list | workflow-run-status | workflow-run-timeline | workflow-run-history-export | workflow-work | workflow-refresh | workflow-retry | workflow-cancel\nProcessing output contracts: processing-output-policy-register | processing-output-policy-export | processing-output-policy-list | processing-output-policy-status | processing-output-policy-revoke\nProcessing proposals: processing-proposal-submit | processing-proposal-list | processing-proposal-status | processing-proposal-adopt | processing-proposal-reject | processing-proposal-withdraw\nProcessing reviews: processing-review-request | processing-review-list | processing-review-status | processing-review-approve | processing-review-reject | processing-review-withdraw | processing-review-adopt\nCollections: workflow-collection-exchange-source | workflow-collection-connections | workflow-collection-workflows | workflow-collection-preview | workflow-collection-start | workflow-collection-status | workflow-collection-list | workflow-collection-work | workflow-collection-refresh | workflow-collection-cancel\nCollected handoffs: workflow-collection-handoff-preview | workflow-collection-handoff-propose | workflow-collection-handoff-list | workflow-collection-handoff-status | workflow-collection-handoff-receipt | workflow-collection-handoff-approve | workflow-collection-handoff-cancel | workflow-collection-handoff-execute\nCaptured routing: workflow-collection-routing-preview | workflow-collection-routing-input-preview | workflow-collection-routing-propose | workflow-collection-routing-status | workflow-collection-routing-current | workflow-collection-routing-details | workflow-collection-routing-receipt | workflow-collection-routing-list | workflow-collection-routing-approve | workflow-collection-routing-revoke | workflow-collection-routing-withdraw\nSchedules: workflow-schedule-workflows | workflow-schedule-preview | workflow-schedule-draft | workflow-schedule-export | workflow-schedule-list | workflow-schedule-status | workflow-schedule-activate | workflow-schedule-suspend | workflow-schedule-revoke | workflow-schedule-tick | workflow-schedule-history | workflow-schedule-occurrence | workflow-schedule-worker\nScheduled arrivals: workflow-arrival-status | workflow-arrival-probe | workflow-arrival-admit | workflow-arrival-cancel\nAssistance: ai-profile-register | ai-profile-status | ai-profile-revoke | ai-propose | ai-diagnose | ai-status | ai-approve | ai-generate | ai-adopt\nIntake: intake-policy-register | intake-policy-export | intake-policy-status | intake-policy-revoke | check-list | check-status | check-processing-contracts | check-run | check-recover | check-release | check-worker | retention-worker | storage-tenants | storage-limit | partner-storage | partner-storage-limit\nWhere freightctl may connect: networks\nRe-checks: check-projection-preview | check-projection-propose | check-projection-status | check-projection-decide | check-projection-start | check-projection-work | check-recheck-preview | check-recheck-propose | check-recheck-list | check-recheck-status | check-recheck-decide | check-recheck-copy\nRetention: retention-policy-status | retention-policy-set | retention-status | legal-hold-place | legal-hold-release | file-delete | retention-sweep | retention-ledger-export | retention-ledger-reapply\nNotifications: notification-subscribe | notification-revoke | notification-status | notify-worker\nMonitoring: transfer-canary | transfer-load | sync | rogue-evaluate\nSupport: support-bundle | support-bundle-verify | certificate-report\nExit: estate-export | estate-receipts-export | estate-run-histories-export | estate-exchange-evidence-export | estate-verify | estate-restore\nIsolated processing: script-run\nGateway: gateway-identity | gateway | gateway-link\nScanners: scanner-register | scanner-status | scanner-revoke\nOpenPGP: pgp-key-register | pgp-key-export | pgp-key-status | pgp-key-revoke | check-signature\nRead docs/development.md. This is an unqualified local custody foundation.")
		return nil
	}
	switch args[0] {
	case "licenses":
		return runLicenses(args[1:], os.Stdout)
	case "as2-mdn-verify":
		return verifyAS2MDN(args[1:], os.Stdout)
	case "as2-message-open", "as2-message-seal":
		return runAS2Message(context.Background(), args[0], args[1:], os.Stdout)
	case "migration-copy-sftp":
		return runMigrationCopy(args[1:], os.Stdout, os.Stderr)
	case "partner-automation-status", "partner-automation-pause", "partner-automation-resume":
		return runPartnerAutomation(args[0], args[1:], os.Stdout, os.Stderr)
	case "migration-freeze-declare", "migration-freeze-cancel", "migration-freeze-list":
		return runMigrationFreeze(args[0], args[1:], os.Stdout, os.Stderr)
	case "migration-compare-sftp":
		return runMigrationCompare(args[1:], os.Stdout, os.Stderr)
	case "notification-subscribe", "notification-revoke", "notification-status", "notify-worker":
		return runNotifications(args[0], args[1:], os.Stdout, os.Stderr)
	case "storage-limit":
		return runStorageLimit(context.Background(), args[1:], os.Stdout, os.Stderr)
	case "worker":
		return runWorker(args[1:], os.Stdout, os.Stderr)
	case "delivery-worker":
		return runDeliveryWorker(args[1:], os.Stdout, os.Stderr)
	case "networks":
		return runNetworks(context.Background(), args[1:], os.Stdout, os.Stderr)
	case "partner-storage", "partner-storage-limit":
		return runPartnerStorage(args[0], args[1:], os.Stdout, os.Stderr)
	case "storage-tenants":
		return runStorageTenants(context.Background(), args[1:], os.Stdout, os.Stderr)
	case "retention-worker":
		return runRetentionWorker(args[1:], os.Stdout, os.Stderr)
	case "check-worker":
		return runCheckWorker(args[1:], os.Stdout, os.Stderr)
	case "attention-digest-create", "attention-digest-list", "attention-digest-revoke", "attention-digest-worker":
		return runAttentionDigests(args[0], args[1:], os.Stdout, os.Stderr)
	case "account-notice-settings-status", "account-notice-settings-set", "account-notice-worker", "account-stop-notices":
		return runAccountNoticeSettings(args[0], args[1:], os.Stdout, os.Stderr)
	case "migration-translate-sftpgo-rules":
		return runMigrationTranslateRules(args[1:], os.Stdout, os.Stderr)
	case "migration-import-sftpgo-accounts":
		return runMigrationImportAccounts(args[1:], os.Stdout, os.Stderr)
	case "account-import":
		return runAccountImport(args[1:], os.Stdout, os.Stderr)
	case "config-plan", "config-apply":
		return runPartnerConfig(args[0], args[1:], os.Stdout, os.Stderr)
	case "migration-cutover-sftp":
		return runMigrationCutover(args[1:], os.Stdout, os.Stderr)
	case "migration-rollback-sftp":
		return runMigrationRollback(args[1:], os.Stdout, os.Stderr)
	case "migration-plan-sftpgo":
		return migrationPlanSFTPGo(args[1:], os.Stdout)
	case "migration-prepare-sftpgo-calendar":
		return migrationPrepareSFTPGoCalendar(args[1:], os.Stdout)
	case "bundle-export":
		return portableFilesExport(args[1:], os.Stdout)
	case "bundle-verify":
		return portableFilesVerify(args[1:], os.Stdout)
	case "bundle-restore":
		return portableFilesRestore(args[1:], os.Stdout)
	case "demo-seed":
		return runDemoSeed(args[1:], os.Stdout, os.Stderr)
	case "estate-files-export":
		return runEstateFilesExport(args[1:], os.Stdout, os.Stderr)
	case "estate-files-restore":
		return runEstateFilesRestore(args[1:], os.Stdout, os.Stderr)
	case "transfer-canary":
		return runTransferCanary(args[1:], os.Stdout)
	case "accelerated-upload":
		return runAcceleratedUpload(args[1:], os.Stdout, os.Stderr)
	case "accelerated-download":
		return runAcceleratedDownload(args[1:], os.Stdout, os.Stderr)
	case "as4-pull":
		return runAS4Pull(args[1:], os.Stdout, os.Stderr)
	case "pesit-pull":
		return runPeSITPull(args[1:], os.Stdout, os.Stderr)
	case "transfer-load":
		return runTransferLoad(args[1:], os.Stdout)
	case "rogue-evaluate":
		return runRogueEvaluate(args[1:], os.Stdout)
	case "script-run":
		return runScriptRun(args[1:], os.Stdout)
	case "sync":
		return runSync(args[1:], os.Stdout)
	case "gateway", "gateway-link", "gateway-identity":
		return runGateway(args[0], args[1:], os.Stdout, os.Stderr)
	case "agent-enroll":
		return runAgentEnroll(args[1:], os.Stdout, os.Stderr)
	case "agent":
		return runAgent(args[1:], os.Stdout, os.Stderr)
	case "agent-service":
		return runAgentService(args[1:], os.Stdout, os.Stderr)
	case "support-bundle":
		return runSupportBundle(args[1:], os.Stdout, os.Stderr)
	case "support-bundle-verify":
		return runSupportBundleVerify(args[1:], os.Stdout, os.Stderr)
	case "certificate-report":
		return runCertificateReport(args[1:], os.Stdout, os.Stderr)
	case "estate-verify":
		return runEstateVerify(args[1:], os.Stdout, os.Stderr)
	case "estate-restore":
		return runEstateRestore(args[1:], os.Stdout)
	case "agent-release-keygen", "agent-release-sign":
		return runAgentRelease(args[0], args[1:], os.Stdout, os.Stderr)
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	defaultToken, defaultOutput, defaultRequest := ".private/partner.token", ".private/audit-export.json", ""
	if args[0] == "audit-report-export" || args[0] == "audit-report-definition-export" {
		defaultOutput = ".private/activity-report-snapshot.json"
	}
	switch args[0] {
	case "estate-export", "estate-receipts-export", "estate-run-histories-export", "estate-exchange-evidence-export", "exchange-download", "workflow-export", "workflow-schedule-export", "connection-export", "processing-output-policy-export", "intake-policy-export", "partner-export", "namespace-receipt-export", "delivery-receipt-export", "as2-outbound-export", "as2-mdn-export", "workflow-run-history-export", "pgp-key-export", "account-export", "exchange-trace-export":
		defaultOutput = ""
	}
	if args[0] == "setup-plan" {
		defaultToken, defaultOutput = ".private/first-admin.token", ".private/setup.json"
	}
	if args[0] == "setup" {
		defaultRequest = ".private/setup.json"
	}
	admin := f.String("admin-dsn-file", ".private/pg-admin.dsn", "protected admin database reference")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	password := f.String("runtime-password-file", ".private/pg-runtime-password", "protected runtime role password reference")
	token := f.String("token-file", defaultToken, "protected token reference")
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	cert := f.String("cert", ".private/localhost.crt", "TLS certificate path")
	key := f.String("key", ".private/localhost.key", "TLS key reference")
	defaultListen := "127.0.0.1:28446"
	if args[0] == "serve-sftp" {
		defaultListen = "127.0.0.1:28447"
	}
	if args[0] == "serve-ftps" {
		defaultListen = "127.0.0.1:28449"
	}
	if args[0] == "serve-as2" {
		defaultListen = "127.0.0.1:28454"
	}
	if args[0] == "serve-smtps" {
		defaultListen = "127.0.0.1:28465"
	}
	if args[0] == "serve-as2-mdn" {
		defaultListen = "127.0.0.1:28455"
	}
	if args[0] == "serve-as4" {
		defaultListen = "127.0.0.1:28456"
	}
	if args[0] == "serve-oftp2" {
		defaultListen = "127.0.0.1:28457"
	}
	if args[0] == "serve-as4-pull" {
		defaultListen = "127.0.0.1:28458"
	}
	if args[0] == "serve-pesit" {
		defaultListen = "127.0.0.1:28459"
	}
	listen := f.String("listen", defaultListen, "numeric loopback address")
	storage := f.String("storage", ".private/custody", "private custody directory")
	maxFile := f.Int64("max-file-bytes", 64<<20, "maximum upload bytes")
	maxStored := f.Int64("max-stored-bytes", 1<<30, "total custody quota, including retained orphans")
	storedObjects(f)
	reconcileBytes := f.Int64("reconcile-max-bytes", 64<<20, "maximum bytes hashed per read-only reconciliation")
	auditKey := f.String("audit-key-file", "", "protected Ed25519 audit signing identity reference")
	auditPublic := f.String("audit-public-file", ".private/audit-signing.pub", "public audit verification identity output")
	auditMaxEvents := f.Int("audit-max-events", 10000, "maximum events per evidence snapshot")
	auditMaxBytes := f.Int("audit-max-bytes", 8<<20, "maximum serialized evidence bytes before base64 encoding")
	auditOutputDir := f.String("output-dir", "", "new or empty private directory for audit-export-segments")
	output := f.String("output", defaultOutput, "new protected artifact output path")
	tenantLabel := f.String("tenant-label", "", "first tenant display label for setup-plan")
	partnerLabel := f.String("partner-label", "", "first partner display label for setup-plan")
	tenantAdministration := f.Bool("tenant-administration", false, "explicitly grant the first administrator tenant directory authority in setup-plan")
	adminLabel := f.String("admin-label", "", "first administrator display label for setup-plan")
	permissions := f.String("permissions", strings.Join(store.DefaultPermissions, ","), "comma-separated scoped account permissions (emergency-access: account administration and audit unless given)")
	emergencyReason := f.String("reason", "", "emergency-access: why access is opened, such as a ticket reference (1 to 110 bytes of printable text); recorded in the audit history")
	emergencyLifetime := f.Duration("lifetime", time.Hour, "emergency-access: how long the emergency account works, 1m to 24h in whole seconds")
	namespaceRoot := f.String("namespace-root", "/", "canonical directory mounted as this identity's virtual root")
	namespaceMax := f.Int("namespace-max-entries", store.DefaultNamespaceEntries, "active virtual entries allowed per partner")
	readPath := f.String("path", "/", "canonical virtual path for namespace-stat, namespace-list, namespace-search (the folder to search below) explicit namespace-properties content read, or the file whose published revisions namespace-revisions lists")
	searchQuery := f.String("query", "", "namespace-search: 2 to 100 characters a name must contain, case-insensitively; account-list: a label substring or an account id prefix")
	pathAfter := f.String("path-after", "", "last virtual path from the previous namespace page")
	pathLimit := f.Int("path-limit", 50, "namespace entries per page,1 to100")
	requestFile := f.String("request-file", defaultRequest, "bounded JSON command or first-run plan reference")
	reportDefinitionID := f.String("report-definition-id", "", "exact saved activity report definition UUID")
	reportAfter := f.String("report-after", "", "last saved activity report definition UUID")
	reportLimit := f.Int("report-limit", 20, "saved activity report page size, 1 to 100")
	reportScheduleID := f.String("report-schedule-id", "", "exact owned activity report schedule UUID")
	reportDue := f.String("report-due", "", "exact UTC due instant of a scheduled report result, e.g. 2026-12-03T08:00:00Z")
	attentionHorizon := f.Duration("attention-horizon", 24*time.Hour, "attention look-ahead and look-back window, 1h to 90 days, whole seconds")
	reportLease := f.Duration("report-lease", time.Minute, "scheduled report worker lease per due window, 2s to 2m")
	idempotencyKey := f.String("idempotency-key", "", "stable namespace operation key")
	uploadID := f.String("upload-id", "", "durable upload session UUID")
	uploadAfter := f.String("upload-after", "", "last upload UUID returned by the previous page")
	uploadLimit := f.Int("upload-limit", 50, "owned uploads per page, at most 100")
	uploadOffset := f.Int64("upload-offset", 0, "expected committed upload offset")
	chunkFile := f.String("chunk-file", "", "bounded chunk input file reference")
	checkpointBytes := f.Int("upload-checkpoint-bytes", 1<<20, "resumable SFTP/FTPS checkpoint size, 64 KiB to 8 MiB")
	uploadExpiry := f.Int64("upload-expiry-seconds", int64(custody.DefaultUploadExpiry/time.Second), "how long a new resumable upload may stay unfinished before its ticket ends, 3600 (one hour) to 2592000 (30 days)")
	maxRequests := f.Int("max-requests", api.DefaultMaxRequests, "how many HTTPS requests may be inside at once, most of them waiting for their client's line, 16 to 8192; one address may hold a quarter of the places and one tenant half")
	deliveryID := f.String("delivery-id", "", "durable outbound delivery UUID")
	deliveryAfter := f.String("delivery-after", "", "last delivery UUID from the previous delivery-list page")
	deliveryLimit := f.Int("delivery-limit", 50, "own deliveries per delivery-list page, at most 100")
	deliveryState := f.String("delivery-state", "", "delivery-list: only deliveries in this state (draft, queued, staging, publishing, retry, succeeded, ambiguous, blocked or cancelled)")
	receiptsLimit := f.Int("receipts-limit", 1000, "members (delivery receipts and AS2 MDNs) per estate-receipts-export archive, at most 5000")
	historiesLimit := f.Int("histories-limit", 1000, "run history pages per estate-run-histories-export archive, at most 5000")
	evidenceAfter := f.String("evidence-after", "", "last exchange UUID from the previous estate-exchange-evidence-export archive")
	evidenceLimit := f.Int("evidence-limit", 1000, "exchanges per estate-exchange-evidence-export archive, at most 5000")
	evidenceDirection := f.String("evidence-direction", "outgoing", "estate-exchange-evidence-export: outgoing (exchanges you offered) or incoming (live views of one receiving endpoint, named by --exchange-endpoint-id)")
	preparedID := f.String("prepared-id", "", "exact prepared AS2 message UUID")
	deliveryHash := f.String("definition-hash", "", "exact reviewed delivery definition digest")
	deliveryRevision := f.Int64("expected-revision", 0, "exact reviewed delivery state revision")
	workflowID := f.String("workflow-id", "", "immutable workflow family UUID")
	connectionID := f.String("connection-id", "", "registered connection family UUID")
	localSourceDirectory := f.String("local-source-directory", "", "absolute private producer directory for connection-local-profile")
	resourceVersion := f.Int("version", 1, "exact workflow or connection version")
	againstVersion := f.Int("against-version", 0, "previous workflow version to compare")
	expectedVersion := f.Int("expected-version", 0, "the newest workflow version you saw (workflow-rollback drafts --version again after it)")
	runID := f.String("run-id", "", "durable workflow run UUID")
	runAfter := f.String("run-after", "", "last run UUID from the previous workflow-run-list page")
	runLimit := f.Int("run-limit", 50, "own runs per workflow-run-list page, at most 100")
	runState := f.String("run-state", "", "workflow-run-list: only runs in this state (queued, running, attention, succeeded, cancelled or kept_local)")
	processingReviewID := f.String("processing-review-id", "", "exact independent processing review UUID")
	processingProposalID := f.String("processing-proposal-id", "", "exact named-executor processing definition proposal UUID")
	processingProposalAfter := f.String("processing-proposal-after", "", "last private processing definition proposal UUID")
	processingProposalLimit := f.Int("processing-proposal-limit", 25, "private processing definition proposals per page,at most100")
	processingReviewAfter := f.String("processing-review-after", "", "last independent processing review UUID")
	processingReviewLimit := f.Int("processing-review-limit", 25, "independent processing review rows per page,at most100")
	processingWorkflowAfter := f.String("processing-workflow-after", "", "last processing workflow family UUID")
	processingWorkflowLimit := f.Int("processing-workflow-limit", 25, "processing workflow families per page,at most100")
	outputPolicyID := f.String("output-policy-id", "", "producer-bound processing output policy family UUID")
	intakePolicyID := f.String("intake-policy-id", "", "partner intake policy family UUID")
	outputPolicyAfter := f.String("output-policy-after", "", "last processing output policy family UUID")
	outputPolicyLimit := f.Int("output-policy-limit", 25, "active authorized output policy rows per page,at most100")
	recheckID := f.String("recheck-id", "", "exact approved re-check intent UUID")
	projectionID := f.String("projection-id", "", "exact immutable record projection intent UUID")
	checkFileID := f.String("file-id", "", "exact immutable file UUID for intake checks or release")
	holdID := f.String("hold-id", "", "exact legal hold UUID to release")
	caseReference := f.String("case-reference", "", "opaque legal hold case reference: letters, digits and ._:/- up to 64")
	retentionLimit := f.Int("retention-limit", 50, "expired files deleted per sweep, at most 100")
	as2MessageID := f.String("as2-message-id", "", "original AS2 Message-ID for a scoped inbound receipt job")
	checkAfter := f.String("check-after", "", "last check file UUID returned by the previous page")
	checkLimit := f.Int("check-limit", 50, "private intake check summaries per page, at most 100")
	checkAll := f.Bool("all-accounts", false, "check-list: the held files of every account, for one that manages intake")
	pgpKeyID := f.String("pgp-key-id", "", "exact registered OpenPGP key family UUID")
	accountID := f.String("account-id", "", "exact account UUID for status")
	noticeAddress := f.String("notice-address", "", "where the account's stop notice goes; empty clears it (account-notice-set)")
	accountAfter := f.String("account-after", "", "last account UUID from the previous page")
	accountLimit := f.Int("account-limit", 50, "account summaries per page, at most 100")
	inactiveDays := f.Int("inactive-days", 0, "account-inactivity and account-group-inactivity: preview how many accounts this many days (7 to 3650) would stop at once; account-inactivity-set and account-group-inactivity-set: the rule's days, 0 to turn it off")
	graceDays := f.Int("grace-days", 0, "link-grace-set: how many days after a person's latest sign-in the links they made keep working (1 to 90), 0 to turn the rule off")
	groupID := f.String("group-id", "", "account group UUID for account-group-inactivity and account-group-inactivity-set")
	partnerAfter := f.String("partner-after", "", "last tenant directory partner UUID")
	partnerLimit := f.Int("partner-limit", 50, "tenant directory entries per page, at most 100")
	targetPartner := f.String("target-partner-id", "", "exact tenant directory partner UUID to export")
	partnerRegistrationEvent := f.String("partner-registration-event-id", "", "original event UUID from partner-list")
	onboardingID := f.String("onboarding-id", "", "partner onboarding plan UUID")
	probeID := f.String("onboarding-probe-id", "", "exact durable onboarding connectivity probe UUID")
	scheduleAfter := f.String("schedule-after", "", "Owned schedule/workflow/history page cursor")
	scheduleLimit := f.Int("schedule-limit", 20, "Owned schedule/workflow/history page size,1 to100")
	collectionID := f.String("collection-id", "", "Exact owned workflow collection job UUID")
	collectionRoutingID := f.String("routing-id", "", "Exact captured-batch routing authorization UUID")
	collectionHandoffID := f.String("collection-handoff-id", "", "Exact owned collected-run handoff UUID")
	collectionInputID := f.String("collection-input-id", "", "Exact owned captured input UUID for plan review")
	collectionAfter := f.String("collection-after", "", "Owned collection or registered-reference page cursor")
	collectionLimit := f.Int("collection-limit", 20, "Collection page size, 1 to 100")
	scheduleID := f.String("schedule-id", "", "Exact owned workflow schedule UUID")
	occurrenceID := f.String("occurrence-id", "", "Exact owned schedule occurrence UUID")
	scheduleExecute := f.Bool("execute", false, "Explicitly execute scheduled runs through ordinary workflow guards")
	schedulePoll := f.Duration("schedule-poll", time.Second, "Schedule worker read polling interval,1s to1m")
	schedulePolls := f.Int("max-polls", 0, "Stop schedule worker after this many polls; zero keeps running")
	dispatchReviewID := f.String("dispatch-review-id", "", "Exact outbound dispatch review ID")
	dispatchReviewAction := f.String("dispatch-review-action", "", "approve, reject, or withdraw exact outbound dispatch review")
	onboardingApprovalID := f.String("onboarding-approval-id", "", "Exact independent review ID")
	onboardingApprovalAction := f.String("onboarding-approval-action", "", "approve, reject, or withdraw exact independent review")
	onboardingObservationID := f.String("onboarding-observation-id", "", "exact reviewed read-only receipt observation UUID")
	onboardingObservationAction := f.String("onboarding-observation-action", "", "approve or cancel the exact receipt observation")
	onboardingHandoffID := f.String("onboarding-handoff-id", "", "exact reviewed queued-run handoff UUID")
	onboardingHandoffAction := f.String("onboarding-handoff-action", "", "approve, cancel or execute the exact queued-run handoff")
	onboardingReleaseID := f.String("onboarding-release-id", "", "exact onboarding release UUID")
	onboardingReleaseAction := f.String("onboarding-release-action", "", "approve, activate, suspend or revoke the exact release revision")
	onboardingTestID := f.String("onboarding-test-id", "", "exact recorded pre-contact onboarding test/run UUID")
	onboardingVersion := f.Int("onboarding-version", 0, "exact onboarding plan version; zero reads the latest")
	onboardingAfter := f.String("onboarding-after", "", "last onboarding plan or probe UUID")
	onboardingLimit := f.Int("onboarding-limit", 50, "onboarding plan or probe rows per page, at most 100")
	newAccountToken := f.String("new-token-file", "", "protected credential reference for account creation or rotation; only its digest enters SQL")
	scannerID := f.String("scanner-id", "", "exact registered local scanner family UUID")
	pgpPublicFile := f.String("pgp-public-file", "", "protected public-key input reference; private packets are refused")
	signatureFile := f.String("signature-file", "", "protected detached binary-signature input reference")
	dataSHA := f.String("data-sha256", "", "exact accepted data SHA-256 bound by the signature attachment")
	policyHash := f.String("policy-hash", "", "exact current intake policy hash bound by the signature attachment")
	aiProfileID := f.String("ai-profile-id", "", "explicit administrator-registered AI profile UUID")
	aiJobID := f.String("ai-job-id", "", "scoped assistance context/job UUID")
	contextHash := f.String("context-hash", "", "exact reviewed disclosure context SHA-256")
	aiEnabled := f.Bool("ai-enabled", false, "opt in to requests to explicitly registered inference endpoints; disabled by default")
	browserSessionSeconds := f.Int("browser-session-seconds", 600, "browser session lifetime in seconds, 1 to 600; new login required after expiry")
	otlpEndpoint := f.String("otlp-traces-endpoint", "", "OTLP/HTTP JSON traces URL (https, or http on a loopback IP) that receives one span per request, and for other commands one CLIENT span per outbound delivery attempt, collection read or AS2 callback; empty disables export")
	otlpCA := f.String("otlp-ca-file", "", "PEM CA bundle trusted for an https OTLP endpoint, in addition to system roots")
	logFormat := f.String("log-format", "json", "serve request log on stderr: json, text or off; for other commands, when given, one stderr line per outbound delivery attempt, collection read or AS2 callback naming its trace_id")
	metricsToken := f.String("metrics-token-file", "", "protected bearer token reference that enables GET /metrics for scrapers; empty leaves metrics disabled")
	ldapConfig := f.String("ldap-config", "", "LDAP directory sign-in configuration JSON (ldaps URL, service bind, user and group search, group-to-role delegation); serve enables POST /v1/ldap/sign-in with it")
	samlConfig := f.String("saml-config", "", "SAML 2.0 sign-in configuration JSON (IdP entity, SSO URL, pinned signing certificate, SP entity and ACS URL, group-to-role delegation); serve enables /v1/saml/start, /v1/saml/acs and /v1/saml/metadata with it")
	linkMailConfig := f.String("link-mail-config", "", "serve: link mail configuration JSON (link_base_url, the relay with a pinned CA and From address, recipient_domains); lets a share link's creator have freightctl email the link to its recipient, never the passcode")
	radiusConfig := f.String("radius-config", "", "RADIUS sign-in configuration JSON (RadSec address, server name, pinned CA, client certificate and key reference, Class-to-role delegation); serve enables POST /v1/radius/sign-in and /v1/radius/sign-in/challenge with it")
	oidcConfig := f.String("oidc-config", "", "OIDC directory sign-in configuration JSON (issuer, client, group-to-role delegation); serve enables /v1/oidc/start and /v1/oidc/callback with it")
	oidcExchangeConfig := f.String("oidc-token-exchange-config", "", "agent sign-in configuration JSON (issuer, token profile, audience, required scope, approved clients with permissions and namespace root); serve enables POST /v1/oidc/token-exchange, which exchanges an identity provider access token for a delegated account credential")
	mfaKeyFile := f.String("mfa-key-file", "", "protected 64-hex-digit key reference (freightctl token) that seals TOTP seeds; serve needs it for MFA enrollment and for sign-in of accounts with MFA on")
	passkeyOrigin := f.String("passkey-origin", "", "serve: the exact https origin people's browsers show for this server, with a host name (for example https://files.example.com); lets accounts with two-step sign-in on add passkeys and security keys and use them instead of a code")
	mfaPreviousKeyFile := f.String("mfa-previous-key-file", "", "during an MFA key rotation: the key reference -mfa-key-file replaces; seeds still sealed with it keep working until mfa-rekey moves them")
	mfaCodeFile := f.String("mfa-code-file", "", "protected file holding a six-digit code or a recovery code, or - to read it from standard input")
	shareID := f.String("share-id", "", "exact share link UUID")
	packageID := f.String("package-id", "", "exact guest package UUID")
	formID := f.String("form-id", "", "exact secure form UUID (form-status, form-close, form-start, form-export)")
	submissionID := f.String("submission-id", "", "exact form submission UUID (form-start)")
	agentID := f.String("agent-id", "", "exact agent UUID (agent-status, agent-rotate, agent-revoke; filters agent-job-list)")
	agentEnrollmentID := f.String("agent-enrollment-id", "", "exact pending agent enrollment UUID (agent-enrollment-withdraw)")
	agentAfter := f.String("agent-after", "", "last agent or job UUID from the previous agent-list or agent-job-list page")
	agentJobID := f.String("agent-job-id", "", "exact agent job UUID (agent-job-status, agent-job-cancel)")
	agentScheduleID := f.String("agent-schedule-id", "", "exact agent job schedule UUID (agent-schedule-status, -pause, -resume, -cancel)")
	agentLimit := f.Int("agent-limit", 50, "agents per page, at most 100")
	guestID := f.String("guest-id", "", "exact guest account UUID (guest-status, guest-reinvite, guest-recover, guest-revoke) or inviter account UUID (guest-delegation-withdraw)")
	logoFile := f.String("logo-file", "", "PNG logo for branding-set: at most 64 KiB, 16 to 512 pixels a side")
	registrationID := f.String("registration-id", "", "exact guest sign-up form UUID (guest-registration-close) or sign-up request UUID (guest-registration-approve, guest-registration-decline)")
	exchangeID := f.String("exchange-id", "", "exact artifact receive-view UUID")
	prepareExchangeIntegrity := f.Bool("prepare-integrity-report", false, "include a report command after verified exchange-download")
	exchangeEndpoint := f.String("exchange-endpoint-id", "", "registered artifact receive endpoint UUID")
	exchangeAfter := f.String("exchange-after", "", "last receive-view UUID from this polling cycle; restart new cycles without it")
	exchangeLimit := f.Int("exchange-limit", 20, "receive views per page, 1 to 100")
	exchangeEnabled := f.Bool("exchange-enabled", true, "enable registered artifact receive views; permissions are still required")
	exchangeLifetime := f.Duration("exchange-max-lifetime", 24*time.Hour, "maximum new receive-view lifetime; positive whole seconds")
	exchangeSenders := f.Int("exchange-max-senders", 16, "maximum explicit senders per receive endpoint, 1 to 128")
	exchangeViews := f.Int("exchange-max-open-views", 128, "maximum unexpired receive views per sender, 1 to 10000")
	exchangeEndpoints := f.Int("exchange-max-endpoints", 1000, "maximum registered receive endpoint IDs per partner, 1 to 10000")
	sshHost := f.String("ssh-host-key-file", ".private/ssh-host.key", "protected Ed25519 SSH host identity reference")
	var sshTransition repeatedFlag
	f.Var(&sshTransition, "ssh-transition-host-key-file", "an earlier server's ECDSA P-256 or RSA host key to keep serving while partners move (repeatable, one per type)")
	var sshAnnounce repeatedFlag
	f.Var(&sshAnnounce, "ssh-announce-host-key-file", "a host key to announce to OpenSSH clients before serving it, so UpdateHostKeys learns it ahead of a rotation (repeatable, at most three)")
	sshPublic := f.String("ssh-public-file", "", "public SSH key reference; host-keygen defaults to host reference plus .pub")
	sshKeyID := f.String("ssh-key-id", "", "registered key UUID to revoke")
	sshConnections := f.Int("ssh-max-connections", 64, "SSH connections at once, 1 to 1024; one address and one account may each hold a quarter, one tenant half")
	sshWriters := f.Int("ssh-max-writers", 32, "files open for upload over SFTP or legacy SCP at once, 1 to 1024; one account may hold a quarter, one tenant half")
	sftpAliasScope := f.String("sftp-login-alias-scope", "", "tenant/partner whose SFTP login aliases (usernames kept from a migration) this listener resolves")
	legacySCP := f.Bool("legacy-scp", false, "enable the literal legacy SCP regular-file profile alongside SFTP;no shell,recursive or timestamp-preservation commands")
	sshSession := f.Duration("ssh-session-limit", time.Hour, "longest an SSH connection may last, so also the longest one file may take; at most 24h")
	sshIdle := f.Duration("ssh-idle-limit", 30*time.Second, "maximum SSH inactivity")
	ftpsImplicit := f.Bool("ftps-implicit", false, "begin TLS before the FTP greeting; default uses explicit AUTH TLS")
	ftpsPassivePorts := f.String("ftps-passive-ports", "", "serve-ftps: fixed passive data ports FIRST-LAST (at most 64), so a firewall or the gateway can carry them; empty uses ephemeral ports")
	ftpsPassiveExposed := f.Int("ftps-passive-exposed", 0, "serve-ftps: the first passive port clients are told, when a gateway or NAT maps ports (default: the first of -ftps-passive-ports)")
	from := proxyFrom(f)
	f.Var(from, "ftps-proxy-from", "the earlier name of -proxy-from")
	ftpsPublicHost := f.String("ftps-public-host", "", "serve-ftps: the IPv4 address PASV replies name, such as the gateway edge's (default: the listen address)")
	ftpsActive := f.Bool("ftps-active", false, "allow encrypted active callbacks only to the control peer's numeric address and unprivileged ports")
	ftpsActiveRelay := f.String("ftps-active-relay", "", "serve-ftps: the gateway link's active_listen (IP:port) for this server's route; active-mode data connections are asked of the link, whose edge dials the client back, and never dialed directly; requires -ftps-active and -proxy-from")
	ftpsConnections := f.Int("ftps-max-connections", 64, "FTPS control connections at once, 1 to 1024; one address and one account may each hold a quarter, one tenant half")
	ftpsWriters := f.Int("ftps-max-writers", 32, "files open for upload over FTPS at once, 1 to 1024; one account may hold a quarter, one tenant half")
	ftpsList := f.Int("ftps-list-limit", 1000, "maximum entries buffered for one FTP directory listing")
	ftpsSession := f.Duration("ftps-session-limit", time.Hour, "longest an FTPS connection may last, so also the longest one file may take; at most 24h")
	ftpsIdle := f.Duration("ftps-idle-limit", 30*time.Second, "maximum FTPS socket inactivity")
	plainFTP := f.Bool("plain-ftp-compat", false, "UNENCRYPTED compatibility (ftp-plain-compat-v1): let listed client networks skip AUTH TLS with a folder-confined, transfer-only credential")
	plainNetworks := f.String("plain-ftp-networks", "", "comma-separated client CIDRs allowed to use plain FTP; required with --plain-ftp-compat")
	listenerMetrics := f.String("metrics-file", "", "TLS listeners: Prometheus textfile to replace atomically with when the --cert certificate expires; empty writes none")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *prepareExchangeIntegrity && args[0] != "exchange-download" {
		return store.ErrExchangeInput
	}
	if args[0] == "serve" || args[0] == "serve-sftp" || args[0] == "serve-ftps" || args[0] == "serve-smtps" || strings.HasPrefix(args[0], "upload-") {
		if *checkpointBytes < int(custody.MinUploadChunk) || *checkpointBytes > int(custody.MaxUploadChunk) || *maxFile < 1 || *maxFile > 1<<30 || *maxStored < *maxFile || *namespaceMax < 1 {
			return errors.New("invalid upload checkpoint, file, storage or namespace budget")
		}
		if *maxRequests < api.MinMaxRequests || *maxRequests > api.MaxMaxRequests {
			return errors.New("--max-requests must be between 16 and 8192")
		}
		if *uploadExpiry < int64(custody.MinUploadExpiry/time.Second) || *uploadExpiry > int64(custody.MaxUploadExpiry/time.Second) {
			return errors.New("--upload-expiry-seconds must be between 3600 (one hour) and 2592000 (30 days)")
		}
	}
	ctx := context.Background()
	if !strings.HasPrefix(args[0], "serve") {
		// Workers run from timers or by hand: their outbound spans are
		// exported and logged only when the operator asks for it.
		workerLogFormat := ""
		f.Visit(func(set *flag.Flag) {
			if set.Name == "log-format" {
				workerLogFormat = *logFormat
			}
		})
		record, closeTracing, err := workerTracing(*otlpEndpoint, *otlpCA, workerLogFormat, os.Stderr)
		if err != nil {
			return err
		}
		defer closeTracing()
		if record != nil {
			ctx = tracecontext.WithRecorder(ctx, record)
		}
	}
	exchangeSettings := custody.ExchangeSettings{}
	if *exchangeEnabled {
		exchangeSettings = custody.ExchangeSettings{MaxLifetime: *exchangeLifetime, MaxSenders: *exchangeSenders, MaxOpenViews: *exchangeViews, MaxEndpoints: *exchangeEndpoints}
		if args[0] == "serve" {
			if _, _, err := (&custody.Service{MaxFile: *maxFile, Exchanges: exchangeSettings}).ExchangeLimits(); err != nil {
				return err
			}
		}
	}
	if args[0] == "serve" && (*browserSessionSeconds < 1 || *browserSessionSeconds > 600) {
		return errors.New("browser session lifetime must be 1 to 600 seconds")
	}
	// A listener without /metrics reports when the certificate partners see
	// expires through a node_exporter textfile, as the transfer canary does,
	// so the shipped alerts warn before partners are refused.
	if *listenerMetrics != "" {
		if !tlsListener(args[0]) {
			return errors.New("--metrics-file applies only to TLS listeners: " + strings.Join(tlsListeners, ", "))
		}
		if err := writeListenerCertificateMetrics(*listenerMetrics, args[0], *cert); err != nil {
			return err
		}
	}
	switch args[0] {
	case "exchange-copy", "exchange-trace", "exchange-trace-export", "exchange-integrity-report", "exchange-integrity-inspect", "exchange-ingress-descriptor", "exchange-endpoint-command", "exchange-endpoint-list", "exchange-endpoint-inspect", "exchange-offer", "exchange-incoming", "exchange-inspect", "exchange-download", "exchange-close", "exchange-source-inspect", "exchange-outgoing", "exchange-outgoing-inspect":
		return runExchanges(ctx, args[0], exchangeOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, ID: *exchangeID, Endpoint: *exchangeEndpoint, After: *exchangeAfter, Output: *output, Limit: *exchangeLimit, MaxFile: *maxFile, MaxStored: *maxStored, NamespaceMax: *namespaceMax, Settings: exchangeSettings, PrepareIntegrityReport: *prepareExchangeIntegrity}, os.Stdout)
	case "workflow-collection-exchange-source", "workflow-collection-handoff-list", "workflow-collection-handoff-receipt", "workflow-collection-handoff-preview", "workflow-collection-handoff-propose", "workflow-collection-handoff-status", "workflow-collection-handoff-approve", "workflow-collection-handoff-cancel", "workflow-collection-handoff-execute", "workflow-collection-connections", "workflow-collection-workflows", "workflow-collection-preview", "workflow-collection-start", "workflow-collection-status", "workflow-collection-list", "workflow-collection-work", "workflow-collection-refresh", "workflow-collection-cancel", "workflow-collection-routing-preview", "workflow-collection-routing-input-preview", "workflow-collection-routing-propose", "workflow-collection-routing-status", "workflow-collection-routing-current", "workflow-collection-routing-details", "workflow-collection-routing-receipt", "workflow-collection-routing-list", "workflow-collection-routing-approve", "workflow-collection-routing-revoke", "workflow-collection-routing-withdraw":
		resourceID := *collectionRoutingID
		if strings.HasPrefix(args[0], "workflow-collection-handoff-") {
			resourceID = *collectionHandoffID
		}
		return runCollection(ctx, args[0], testCLIOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, ID: *collectionID, Run: resourceID, Plan: *collectionInputID, After: *collectionAfter, Limit: *collectionLimit, MaxFile: *maxFile, MaxStored: *maxStored})
	case "workflow-schedule-workflows", "workflow-schedule-preview", "workflow-schedule-draft", "workflow-schedule-status", "workflow-schedule-list", "workflow-schedule-history", "workflow-schedule-occurrence", "workflow-schedule-tick", "workflow-schedule-activate", "workflow-schedule-suspend", "workflow-schedule-revoke", "workflow-schedule-worker", "workflow-arrival-status", "workflow-arrival-probe", "workflow-arrival-admit", "workflow-arrival-cancel":
		return runSchedule(ctx, args[0], scheduleCLIOptions{testCLIOptions: testCLIOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, ID: *scheduleID, Run: *occurrenceID, After: *scheduleAfter, Limit: *scheduleLimit, MaxFile: *maxFile, MaxStored: *maxStored}, Version: *resourceVersion, Execute: *scheduleExecute, Poll: *schedulePoll, MaxPolls: *schedulePolls})
	case "dispatch-policy-status", "dispatch-policy-set", "dispatch-delivery-status", "dispatch-review-preview", "dispatch-review-propose", "dispatch-review-list", "dispatch-review-status", "dispatch-review-decide":
		return runOutboundApproval(ctx, args[0], testCLIOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, ID: *dispatchReviewID, Action: *dispatchReviewAction, Run: *deliveryID, After: *onboardingAfter, Limit: *onboardingLimit, MaxFile: *maxFile, MaxStored: *maxStored})
	case "partner-onboarding-approval-policy-status", "partner-onboarding-approval-policy-set", "partner-onboarding-approval-review-preview", "partner-onboarding-approval-review-propose", "partner-onboarding-approval-review-list", "partner-onboarding-approval-review-status", "partner-onboarding-approval-review-decide":
		return runOnboardingTest(ctx, args[0], testCLIOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, ID: *onboardingApprovalID, Action: *onboardingApprovalAction, After: *onboardingAfter, Limit: *onboardingLimit, MaxFile: *maxFile, MaxStored: *maxStored})
	case "partner-onboarding-observation-preview", "partner-onboarding-observation-propose", "partner-onboarding-observation-list", "partner-onboarding-observation-status", "partner-onboarding-observation-decide", "partner-onboarding-observation-work":
		return runOnboardingTest(ctx, args[0], testCLIOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, Plan: *onboardingID, ID: *onboardingObservationID, Action: *onboardingObservationAction, After: *onboardingAfter, Limit: *onboardingLimit, MaxFile: *maxFile, MaxStored: *maxStored})
	case "partner-onboarding-handoff-preview", "partner-onboarding-handoff-propose", "partner-onboarding-handoff-list", "partner-onboarding-handoff-status", "partner-onboarding-handoff-decide":
		return runOnboardingTest(ctx, args[0], testCLIOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, Plan: *onboardingID, ID: *onboardingHandoffID, Action: *onboardingHandoffAction, After: *onboardingAfter, Limit: *onboardingLimit, MaxFile: *maxFile, MaxStored: *maxStored})
	case "partner-onboarding-release-preview", "partner-onboarding-release-propose", "partner-onboarding-release-status", "partner-onboarding-release-list", "partner-onboarding-release-decide", "partner-onboarding-production-preview", "partner-onboarding-production-start", "partner-onboarding-production-list", "partner-onboarding-production-status":
		return runOnboardingTest(ctx, args[0], testCLIOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, Plan: *onboardingID, ID: *onboardingReleaseID, Run: *runID, Action: *onboardingReleaseAction, After: *onboardingAfter, Limit: *onboardingLimit, MaxFile: *maxFile, MaxStored: *maxStored})
	case "partner-onboarding-test-preview", "partner-onboarding-test-start", "partner-onboarding-test-list", "partner-onboarding-test-status", "partner-onboarding-test-review":
		return runOnboardingTest(ctx, args[0], testCLIOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, Plan: *onboardingID, ID: *onboardingTestID, After: *onboardingAfter, Limit: *onboardingLimit, MaxFile: *maxFile, MaxStored: *maxStored})

	case "partner-onboarding-probe-start", "partner-onboarding-probe-list", "partner-onboarding-probe-status", "partner-onboarding-probe-work", "partner-onboarding-exchange-review":
		return runOnboardingProbe(ctx, args[0], probeCLIOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile, Key: *idempotencyKey, Plan: *onboardingID, ID: *probeID, After: *onboardingAfter, Hash: *deliveryHash, Limit: *onboardingLimit})
	case "partner-onboarding-save", "partner-onboarding-list", "partner-onboarding-status":
		return runOnboarding(ctx, args[0], *dsn, *token, *tenant, *partner, *requestFile, *idempotencyKey, *onboardingID, *onboardingAfter, *onboardingVersion, *onboardingLimit)
	case "partner-create", "partner-list", "tenant-admin-grant", "tenant-admin-revoke", "tenant-admin-status":
		return runPartners(ctx, args[0], *admin, *dsn, *token, *tenant, *partner, *requestFile, *idempotencyKey, *partnerAfter, *newAccountToken, *accountID, *partnerLimit)
	case "estate-export":
		return runEstateExport(ctx, *dsn, *token, *tenant, *partner, *output, os.Stdout)
	case "estate-receipts-export":
		// AS2 MDNs are filed only from the custody storage the operator
		// names; without --storage they are listed as skipped.
		withStorage := false
		f.Visit(func(set *flag.Flag) { withStorage = withStorage || set.Name == "storage" })
		return runEstateReceiptsExport(ctx, *dsn, *token, *tenant, *partner, *output, *deliveryAfter, *storage, withStorage, *receiptsLimit, os.Stdout)
	case "estate-run-histories-export":
		return runEstateRunHistoriesExport(ctx, *dsn, *token, *tenant, *partner, *storage, *output, *runAfter, *historiesLimit, os.Stdout)
	case "estate-exchange-evidence-export":
		return runEstateExchangeEvidenceExport(ctx, *dsn, *token, *tenant, *partner, *output, *evidenceDirection, *exchangeEndpoint, *evidenceAfter, *evidenceLimit, *maxFile, exchangeSettings, os.Stdout)
	case "partner-export":
		return portableConfigurationExport(ctx, *dsn, *token, *tenant, *partner, *output, "partner", workflow.Reference{ID: *targetPartner}, portablePartnerExporter(*partnerRegistrationEvent), os.Stdout)
	case "setup-plan":
		if err := prepareSetup(*output, *token, *storage, *tenantLabel, *partnerLabel, *adminLabel, *tenantAdministration); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"plan_file": *output, "credential_file": *token, "next_action": "Review the saved plan, then run setup --request-file with that plan and the matching deployment-admin reference. Preserve both files for exact retry."})
	case "setup":
		result, err := applySetup(ctx, *admin, *requestFile)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "account-notice-status", "account-notice-set":
		return runAccountNotice(ctx, args[0], *dsn, *token, *tenant, *partner, *accountID, *noticeAddress, *deliveryRevision, os.Stdout)
	case "account-create", "account-update", "account-rotate", "account-revoke", "account-list", "account-status", "account-export":
		return runAccounts(ctx, args[0], *dsn, *token, *tenant, *partner, *requestFile, *idempotencyKey, *accountID, *accountAfter, *newAccountToken, *output, *deliveryRevision, *accountLimit, *searchQuery)
	case "scanner-register", "scanner-status", "scanner-revoke":
		return runScanner(ctx, args[0], *dsn, *token, *tenant, *partner, *requestFile, *idempotencyKey, *scannerID, *deliveryHash, *resourceVersion, *deliveryRevision)
	case "pgp-key-register", "pgp-key-status", "pgp-key-export", "pgp-key-revoke", "check-signature":
		return runPGP(ctx, args[0], pgpOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey, KeyID: *pgpKeyID, FileID: *checkFileID, PublicFile: *pgpPublicFile, SignatureFile: *signatureFile, DataSHA: *dataSHA, PolicyHash: *policyHash, DefinitionHash: *deliveryHash, Output: *output, Version: *resourceVersion, Revision: *deliveryRevision, MaxStored: *maxStored})
	case "check-projection-preview", "check-projection-propose", "check-projection-status", "check-projection-decide", "check-projection-start", "check-projection-work", "check-recheck-preview", "check-recheck-propose", "check-recheck-status", "check-recheck-list", "check-recheck-decide", "check-recheck-copy":
		return runRechecks(ctx, args[0], *dsn, *token, *tenant, *partner, *storage, *requestFile, *idempotencyKey, *checkFileID, *recheckID, *projectionID, *checkAfter, *checkLimit, *namespaceMax, *maxFile, *maxStored)
	case "intake-policy-register", "intake-policy-status", "intake-policy-revoke", "check-list", "check-status", "check-processing-contracts", "check-run", "check-recover", "check-release":
		return runChecks(ctx, args[0], *dsn, *token, *tenant, *partner, *storage, *requestFile, *idempotencyKey, *checkFileID, *checkAfter, *checkLimit, *namespaceMax, *checkAll)
	case "intake-policy-export":
		return portableConfigurationExport(ctx, *dsn, *token, *tenant, *partner, *output, "intake-policy", workflow.Reference{ID: *intakePolicyID, Version: *resourceVersion, Hash: *deliveryHash}, preparePortableIntakePolicy, os.Stdout)
	case "ai-profile-register", "ai-profile-status", "ai-profile-revoke", "ai-propose", "ai-diagnose", "ai-status", "ai-approve", "ai-generate", "ai-adopt":
		return runAssistance(ctx, args[0], *dsn, *token, *tenant, *partner, *requestFile, *idempotencyKey, *aiProfileID, *aiJobID, *contextHash, *deliveryHash, *resourceVersion, *deliveryRevision, *aiEnabled)
	case "processing-review-request", "processing-review-list", "processing-review-status", "processing-review-approve", "processing-review-reject", "processing-review-withdraw", "processing-review-adopt":
		return runProcessingReview(ctx, args[0], processingReviewCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile, Key: *idempotencyKey, ID: *processingReviewID, After: *processingReviewAfter, Limit: *processingReviewLimit})
	case "processing-proposal-submit", "processing-proposal-list", "processing-proposal-status", "processing-proposal-adopt", "processing-proposal-reject", "processing-proposal-withdraw":
		return runProcessingProposal(ctx, args[0], processingReviewCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile, Key: *idempotencyKey, ID: *processingProposalID, After: *processingProposalAfter, Limit: *processingProposalLimit})
	case "processing-workflow-list":
		return runProcessingReview(ctx, args[0], processingReviewCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, After: *processingWorkflowAfter, Limit: *processingWorkflowLimit})
	case "processing-output-policy-register", "processing-output-policy-list", "processing-output-policy-status", "processing-output-policy-revoke":
		return runOutputPolicy(ctx, args[0], outputPolicyCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile, Key: *idempotencyKey, ID: *outputPolicyID, Version: *resourceVersion, After: *outputPolicyAfter, Limit: *outputPolicyLimit})
	case "processing-output-policy-export":
		return portableConfigurationExport(ctx, *dsn, *token, *tenant, *partner, *output, "output-policy", workflow.Reference{ID: *outputPolicyID, Version: *resourceVersion, Hash: *deliveryHash}, preparePortableOutputPolicy, os.Stdout)
	case "connection-local-profile":
		return runLocalSourceProfile(ctx, *dsn, *token, *tenant, *partner, *localSourceDirectory, *output, os.Stdout)
	case "connection-export":
		return portableConfigurationExport(ctx, *dsn, *token, *tenant, *partner, *output, "connection", workflow.Reference{ID: *connectionID, Version: *resourceVersion, Hash: *deliveryHash}, (*workflow.Service).PreparePortableConnection, os.Stdout)
	case "workflow-export":
		return portableConfigurationExport(ctx, *dsn, *token, *tenant, *partner, *output, "workflow", workflow.Reference{ID: *workflowID, Version: *resourceVersion, Hash: *deliveryHash}, (*workflow.Service).PreparePortableWorkflow, os.Stdout)
	case "workflow-schedule-export":
		return portableConfigurationExport(ctx, *dsn, *token, *tenant, *partner, *output, "schedule", workflow.Reference{ID: *scheduleID, Version: *resourceVersion, Hash: *deliveryHash}, (*workflow.Service).PreparePortableSchedule, os.Stdout)
	case "onward-preview", "onward-start", "onward-receipt", "onward-reconcile", "connection-register", "connection-provision", "connection-status", "connection-revoke", "workflow-validate", "workflow-draft", "workflow-rollback", "workflow-status", "workflow-approve", "workflow-revoke", "workflow-run-preview", "workflow-run", "workflow-run-status", "workflow-run-timeline", "workflow-run-history-export", "workflow-work", "workflow-refresh", "workflow-diff", "workflow-retry", "workflow-cancel":
		return runWorkflow(ctx, args[0], *dsn, *token, *tenant, *partner, *storage, *requestFile, *idempotencyKey, *workflowID, *connectionID, *runID, *deliveryHash, *output, *resourceVersion, *againstVersion, *expectedVersion, *deliveryRevision, *maxFile, *maxStored)
	case "delivery-list":
		return runDeliveryList(ctx, *dsn, *token, *tenant, *partner, *deliveryAfter, *deliveryState, *deliveryLimit, os.Stdout)
	case "workflow-run-list":
		return runWorkflowRunList(ctx, *dsn, *token, *tenant, *partner, *runAfter, *runState, *runLimit, os.Stdout)
	case "restore-hold":
		// Deployment maintenance right after a restore from backup, before
		// any freightctl process starts.
		held, err := store.HoldAfterRestore(ctx, *admin)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(held)
	case "delivery-create", "delivery-status", "delivery-acknowledgements", "delivery-approve", "delivery-cancel", "delivery-release", "delivery-retry", "delivery-work", "delivery-reconcile", "delivery-receipt-export", "as2-mdn-export":
		return runDelivery(ctx, args[0], *dsn, *token, *tenant, *partner, *storage, *requestFile, *idempotencyKey, *deliveryID, *deliveryHash, *output, *deliveryRevision, *maxFile, *maxStored)
	case "as2-inbound-mdn-status", "as2-inbound-mdn-work", "as2-inbound-mdn-cancel":
		return runAS2InboundReceiptJob(ctx, args[0], *dsn, *storage, *tenant, *partner, *token, *requestFile, *checkFileID, *as2MessageID, *deliveryRevision, *maxStored)
	case "as2-outbound-prepare", "as2-outbound-export":
		return runDelivery(ctx, args[0], *dsn, *token, *tenant, *partner, *storage, *requestFile, *idempotencyKey, *preparedID, *deliveryHash, *output, *deliveryRevision, *maxFile, *maxStored)
	case "init":
		return store.Migrate(ctx, *admin, *password)
	case "schema-version":
		return json.NewEncoder(os.Stdout).Encode(struct {
			Version int `json:"schema_version"`
		}{store.SchemaVersion()})
	case "token":
		return secure.WriteToken(*token)
	case "emergency-access":
		// The credential goes to a path the operator names, never a default.
		var selected []string
		named := false
		f.Visit(func(set *flag.Flag) {
			if set.Name == "permissions" && *permissions != "" {
				selected = strings.Split(*permissions, ",")
			}
			named = named || set.Name == "token-file"
		})
		if !named {
			return errors.New("emergency-access needs -token-file: a new owner-only path for the emergency credential")
		}
		return runEmergencyAccess(ctx, *admin, *tenant, *partner, *token, *emergencyReason, selected, *emergencyLifetime, os.Stdout, os.Stderr)
	case "enroll":
		selected := []string{}
		if *permissions != "" {
			selected = strings.Split(*permissions, ",")
		}
		return store.ProvisionPolicy(ctx, *admin, *tenant, *partner, *token, selected, *namespaceRoot)
	case "upload-create", "upload-list", "upload-status", "upload-append", "upload-complete", "upload-abort":
		secret, err := secure.ReadSecret(*token, 64)
		if err != nil {
			return err
		}
		scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(secret.Bytes)}
		secret.Close()
		db, err := store.Open(ctx, *dsn)
		if err != nil {
			return err
		}
		defer db.Pool.Close()
		service := &custody.Service{DB: db, MaxFile: *maxFile, MaxStored: *maxStored, NamespaceMaxEntries: *namespaceMax, UploadCheckpointBytes: *checkpointBytes, UploadExpiry: time.Duration(*uploadExpiry) * time.Second}

		if args[0] != "upload-abort" {
			var disk *custody.Disk
			if args[0] == "upload-create" {
				disk, err = custody.Open(*storage)
			} else {
				disk, err = custody.OpenExisting(*storage)
			}
			if err != nil {
				return err
			}
			defer disk.Close()
			service.Disk = disk
		}
		if args[0] == "upload-status" {
			result, err := service.UploadStatus(ctx, scope, *uploadID)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(result)
		}
		if args[0] == "upload-list" {
			result, err := service.ListUploads(ctx, scope, *uploadAfter, *uploadLimit)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(result)
		}

		var result *custody.UploadResult
		switch args[0] {
		case "upload-create":
			input, err := os.Open(*requestFile)
			if err != nil {
				return errors.New("cannot open upload request reference")
			}
			defer input.Close()
			st, err := input.Stat()
			if err != nil || !st.Mode().IsRegular() || st.Size() > 16<<10 {
				return errors.New("upload request must be bounded regular JSON")
			}
			var request custody.CreateUpload
			if err = decodeCLIControl(input, &request, 16<<10); err != nil {
				return errors.New("invalid upload request JSON")
			}
			result, err = service.CreateUpload(ctx, scope, *idempotencyKey, request)
		case "upload-append":
			input, openErr := os.Open(*chunkFile)
			if openErr != nil {
				return errors.New("cannot open chunk reference")
			}
			defer input.Close()
			st, statErr := input.Stat()
			if statErr != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > custody.MaxUploadChunk {
				return errors.New("chunk must be a regular file of 1 byte to 8 MiB")
			}
			h := secure.NewDigest()
			n, copyErr := io.CopyBuffer(h, io.LimitReader(input, custody.MaxUploadChunk+1), make([]byte, 32<<10))
			if copyErr != nil || n != st.Size() {
				return custody.ErrIntegrity
			}
			if _, err = input.Seek(0, io.SeekStart); err != nil {
				return err
			}
			result, err = service.AppendUpload(ctx, scope, *uploadID, *idempotencyKey, *uploadOffset, n, fmt.Sprintf("%x", h.Sum(nil)), input)
		case "upload-complete":
			result, err = service.CompleteUpload(ctx, scope, *uploadID, *idempotencyKey)
		case "upload-abort":
			result, err = service.AbortUpload(ctx, scope, *uploadID, *idempotencyKey)
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "identity", "namespace", "namespace-stat", "namespace-list", "namespace-search", "namespace-properties", "namespace-revisions", "namespace-receipt", "namespace-receipt-export":
		if (args[0] == "namespace-receipt" || args[0] == "namespace-receipt-export") && !store.ValidNamespaceRequestKey(*idempotencyKey) {
			return errors.New("receipt requires the original namespace command key")
		}
		if args[0] == "namespace-receipt-export" {
			if err := validatePortableOutput(*output); err != nil {
				return err
			}
		}
		if args[0] == "namespace-properties" || args[0] == "namespace-revisions" {
			canonical, err := vpath.Canonical(*readPath)
			if err != nil || canonical != *readPath || vpath.ControlPath(canonical) {
				return vpath.ErrPath
			}
		}
		if args[0] == "namespace-stat" || args[0] == "namespace-list" || args[0] == "namespace-search" || args[0] == "namespace-properties" || args[0] == "namespace-revisions" {
			readContext, stopRead := context.WithTimeout(ctx, 10*time.Second)
			defer stopRead()
			ctx = readContext
		}
		if args[0] == "namespace" && *namespaceMax < 1 {
			return errors.New("namespace entry budget must be positive")
		}
		secret, err := secure.ReadSecret(*token, 64)
		if err != nil {
			return err
		}
		scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(secret.Bytes)}
		secret.Close()
		db, err := store.Open(ctx, *dsn)
		if err != nil {
			return err
		}
		defer db.Pool.Close()
		if args[0] == "identity" {
			info, err := db.Identity(ctx, scope)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(info)
		}
		if args[0] == "namespace-stat" || args[0] == "namespace-list" || args[0] == "namespace-search" || args[0] == "namespace-properties" || args[0] == "namespace-revisions" {
			service := &custody.Service{DB: db}
			var result any
			if args[0] == "namespace-search" {
				if *pathLimit < 1 || *pathLimit > store.SearchMaxResults {
					return errors.New("namespace search limit must be between 1 and 100")
				}
				result, err = service.SearchPath(ctx, scope, *readPath, *searchQuery, *pathAfter, *pathLimit)
			} else if args[0] == "namespace-stat" {
				result, err = service.StatPath(ctx, scope, *readPath)
			} else if args[0] == "namespace-properties" {
				result, err = service.ReadNamespacePropertySnapshot(ctx, scope, *readPath)
			} else if args[0] == "namespace-revisions" {
				result, err = service.ReadEntryRevisions(ctx, scope, *readPath)
			} else {
				if *pathLimit < 1 || *pathLimit > 100 {
					return errors.New("namespace page limit must be between 1 and 100")
				}
				result, err = service.ListPath(ctx, scope, *readPath, *pathAfter, *pathLimit)
			}
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(result)
		}
		input, err := os.Open(*requestFile)
		if err != nil {
			return errors.New("cannot open command reference")
		}
		defer input.Close()
		st, err := input.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() > 16<<10 {
			return errors.New("command must be a bounded regular JSON file")
		}
		var command store.PathCommand
		if err = decodeCLIControl(input, &command, 16<<10); err != nil {
			return errors.New("invalid namespace command JSON")
		}
		service := &custody.Service{DB: db, NamespaceMaxEntries: *namespaceMax, UploadCheckpointBytes: *checkpointBytes, UploadExpiry: time.Duration(*uploadExpiry) * time.Second}
		if args[0] == "namespace-receipt" {
			receipt, err := service.ReadPathCommandReceipt(ctx, scope, *idempotencyKey, command)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(receipt)
		}
		if args[0] == "namespace-receipt-export" {
			workflowService := workflow.Service{Custody: service}
			return writePortableArtifact(ctx, *output, "namespace-receipt", func(staged io.Writer) (*workflow.PortableExportReceipt, error) {
				return workflowService.PreparePortableNamespaceReceipt(ctx, scope, *idempotencyKey, command, staged)
			}, os.Stdout)
		}
		if namespaceCommandNeedsStorage(command.Operation) {
			disk, err := custody.OpenExisting(*storage)
			if err != nil {
				return err
			}
			defer disk.Close()
			service.Disk = disk
		}
		result, err := service.PathCommand(ctx, scope, *idempotencyKey, command)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "dev-cert":
		return secure.DevCertificate(*cert, *key)
	case "audit-keygen":
		path := *auditKey
		if path == "" {
			path = ".private/audit-signing.key"
		}
		return secure.GenerateAuditIdentity(path, *auditPublic)
	case "ssh-host-keygen":
		public := *sshPublic
		if public == "" {
			public = *sshHost + ".pub"
		}
		return secure.GenerateSSHHostIdentity(*sshHost, public)
	case "ssh-key-enroll", "ssh-key-revoke":
		operation, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var public secure.SSHPublic
		var err error
		revoke := ""
		if args[0] == "ssh-key-enroll" {
			if *sshPublic == "" {
				return errors.New("SSH enrollment requires an explicit public key reference")
			}
			public, err = secure.ReadSSHPublic(*sshPublic)
			if err != nil {
				return err
			}
		} else {
			revoke = *sshKeyID
			if !store.ValidID(revoke) {
				return errors.New("SSH revocation requires a key UUID")
			}
		}
		result, err := store.ManageSSHKey(operation, *admin, *token, *tenant, *partner, public, revoke)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "audit-history":
		return runAuditHistory(ctx, auditHistoryOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile}, os.Stdout)
	case "audit-report":
		return runActivityReport(ctx, auditHistoryOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile}, os.Stdout)
	case "audit-report-export":
		return runActivityReportExport(ctx, auditHistoryOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile}, *auditKey, *auditMaxEvents, *auditMaxBytes, *output)
	case "audit-report-definition-save", "audit-report-definition-list", "audit-report-definition-status", "audit-report-definition-export":
		return runActivityReportDefinition(ctx, args[0], auditHistoryOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile}, *reportDefinitionID, *reportAfter, *reportLimit, *auditKey, *auditMaxEvents, *auditMaxBytes, *output, os.Stdout)
	case "audit-report-schedule-create", "audit-report-schedule-list", "audit-report-schedule-status", "audit-report-schedule-pause", "audit-report-schedule-resume", "audit-report-schedule-result-export", "audit-report-schedule-work":
		return runActivityReportSchedule(ctx, args[0], reportScheduleOptions{auditHistoryOptions: auditHistoryOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile},
			ID: *reportScheduleID, After: *reportAfter, Due: *reportDue, Key: *auditKey, Output: *output, Limit: *reportLimit, MaxEvents: *auditMaxEvents, MaxBytes: *auditMaxBytes,
			Revision: *deliveryRevision, Poll: *schedulePoll, Lease: *reportLease, MaxPolls: *schedulePolls}, os.Stdout)
	case "share-create", "share-list", "share-status", "share-recall":
		return runShare(ctx, args[0], shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Key: *idempotencyKey, ID: *shareID, Input: *requestFile, Output: *output}, os.Stdout)
	case "package-create", "package-list", "package-status", "package-approve", "package-reject", "package-recall", "package-approval-rule", "package-approval-rule-set":
		return runPackage(ctx, args[0], shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Key: *idempotencyKey, ID: *packageID, Input: *requestFile, Output: *output}, os.Stdout)
	case "agent-enrollment-create", "agent-enrollment-withdraw", "agent-list", "agent-status", "agent-rotate", "agent-revoke", "agent-job-create", "agent-job-list", "agent-job-status", "agent-job-cancel",
		"agent-schedule-create", "agent-schedule-list", "agent-schedule-status", "agent-schedule-pause", "agent-schedule-resume", "agent-schedule-cancel":
		id := *agentEnrollmentID
		switch args[0] {
		case "agent-list", "agent-job-list", "agent-schedule-list":
			id = *agentAfter
		case "agent-job-status", "agent-job-cancel":
			id = *agentJobID
		case "agent-schedule-status", "agent-schedule-pause", "agent-schedule-resume", "agent-schedule-cancel":
			id = *agentScheduleID
		}
		return runAgentAdmin(ctx, args[0], shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Key: *idempotencyKey, ID: id, Input: *requestFile, Output: *output}, *agentID, *agentLimit, os.Stdout)
	case "guest-invite", "guest-list", "guest-status", "guest-reinvite", "guest-recover", "guest-revoke", "guest-delegate", "guest-delegation-list", "guest-delegation-withdraw":
		return runGuest(ctx, args[0], shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Key: *idempotencyKey, ID: *guestID, Input: *requestFile, Output: *output}, os.Stdout)
	case "account-template-list", "account-template-save", "account-create-from-template", "account-group-list", "account-group-save", "sftp-alias-list", "sftp-alias-set":
		return runAccountTemplates(ctx, args[0], shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Key: *idempotencyKey, Input: *requestFile}, *newAccountToken, *namespaceMax, os.Stdout)
	case "account-inactivity", "account-inactivity-set", "account-reactivate", "account-group-inactivity", "account-group-inactivity-set":
		id := *accountID
		if strings.HasPrefix(args[0], "account-group-") {
			id = *groupID
		}
		return runAccountInactivity(ctx, args[0], shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner}, id, *inactiveDays, *deliveryRevision, os.Stdout)
	case "link-grace", "link-grace-set":
		return runLinkGrace(ctx, args[0], shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner}, *graceDays, *deliveryRevision, os.Stdout)
	case "branding-status", "branding-set":
		return runBranding(ctx, args[0], shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Input: *requestFile}, *logoFile, os.Stdout)
	case "guest-registration-publish", "guest-registration-list", "guest-registration-close", "guest-registration-approve", "guest-registration-decline":
		return runGuestRegistration(ctx, args[0], shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Key: *idempotencyKey, ID: *registrationID, Input: *requestFile, Output: *output}, os.Stdout)
	case "form-publish", "form-list", "form-status", "form-close", "form-start", "form-export":
		return runForm(ctx, args[0], formCLI{shareCLI: shareCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Key: *idempotencyKey, ID: *formID, Input: *requestFile, Output: *output}, Submission: *submissionID}, os.Stdout)
	case "mfa-status", "mfa-enroll", "mfa-confirm", "mfa-disable", "mfa-reset", "mfa-rekey":
		return runMFA(ctx, args[0], mfaCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Key: *idempotencyKey, Account: *accountID,
			MFAKey: *mfaKeyFile, PreviousMFAKey: *mfaPreviousKeyFile, CodeFile: *mfaCodeFile, Output: *output}, os.Stdin, os.Stdout)
	case "retention-policy-status", "retention-policy-set", "retention-status", "legal-hold-place", "legal-hold-release", "file-delete", "retention-sweep", "retention-ledger-export", "retention-ledger-reapply":
		return runRetention(ctx, args[0], retentionCLI{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner, Storage: *storage, Input: *requestFile, Key: *idempotencyKey,
			FileID: *checkFileID, HoldID: *holdID, CaseReference: *caseReference, Limit: *retentionLimit, MaxFile: *maxFile, MaxStored: *maxStored, Output: *output}, os.Stdout)
	case "attention":
		// Who is near its storage limit is read only from the storage the
		// operator names; without --storage that section stays hidden.
		named := ""
		f.Visit(func(set *flag.Flag) {
			if set.Name == "storage" {
				named = *storage
			}
		})
		return runAttention(ctx, auditHistoryOptions{DSN: *dsn, Token: *token, Tenant: *tenant, Partner: *partner}, *attentionHorizon, named, *maxStored, os.Stdout, os.Stderr)
	case "audit-export-segments":
		return runAuditExportSegments(ctx, *dsn, *token, *tenant, *partner, *auditKey, *auditOutputDir, *auditMaxEvents, *auditMaxBytes, os.Stdout)
	case "audit-export":
		if _, err := os.Lstat(*output); !os.IsNotExist(err) {
			return errors.New("artifact output must be a new file")
		}
		secret, err := secure.ReadSecret(*token, 64)
		if err != nil {
			return err
		}
		scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(secret.Bytes)}
		secret.Close()
		db, err := store.Open(ctx, *dsn)
		if err != nil {
			return err
		}
		defer db.Pool.Close()
		envelope, err := (&audit.Service{DB: db, KeyFile: *auditKey, MaxEvents: *auditMaxEvents, MaxBytes: *auditMaxBytes}).Export(ctx, scope)
		if err != nil {
			return err
		}
		return writeArtifact(*output, envelope)
	case "reconcile":
		secret, err := secure.ReadSecret(*token, 64)
		if err != nil {
			return err
		}
		scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(secret.Bytes)}
		secret.Close()
		db, err := store.Open(ctx, *dsn)
		if err != nil {
			return err
		}
		defer db.Pool.Close()
		disk, err := custody.OpenExisting(*storage)
		if err != nil {
			return err
		}
		defer disk.Close()
		// Nobody waits at the other end of a web request here.
		service := &custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: *maxStored, ReconcileMaxBytes: *reconcileBytes, ReconcileTimeout: 12 * time.Hour}
		report, err := service.Reconcile(ctx, scope)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(report)
	case "serve-oftp2":
		return runServeOFTP2(ctx, oftpReceiveOptions{ProxyFrom: *from, DSN: *dsn, Storage: *storage, Listen: *listen, Cert: *cert, Key: *key, Config: *requestFile, MetricsFile: *listenerMetrics,
			Tenant: *tenant, Partner: *partner, Token: *token, MaxFile: *maxFile, MaxStored: *maxStored, NamespaceMax: *namespaceMax})
	case "serve-pesit":
		return runServePeSIT(ctx, pesitReceiveOptions{ProxyFrom: *from, DSN: *dsn, Storage: *storage, Listen: *listen, Cert: *cert, Key: *key, Config: *requestFile, MetricsFile: *listenerMetrics,
			Tenant: *tenant, Partner: *partner, Token: *token, MaxFile: *maxFile, MaxStored: *maxStored, NamespaceMax: *namespaceMax})
	case "serve-smtps":
		return runServeSMTPS(ctx, smtpsOptions{ProxyFrom: *from, DSN: *dsn, Storage: *storage, Listen: *listen, Cert: *cert, Key: *key, Config: *requestFile, LogFormat: *logFormat, MetricsFile: *listenerMetrics, MaxFile: *maxFile, MaxStored: *maxStored, NamespaceMax: *namespaceMax})
	case "serve-ftps":
		host, _, err := net.SplitHostPort(*listen)
		if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			return errors.New("development FTPS profile requires numeric loopback")
		}
		plain, err := plainFTPPolicy(*plainFTP, *plainNetworks, *ftpsImplicit)
		if err != nil {
			return err
		}
		identity, err := secure.LoadFTPSIdentity(*cert, *key)
		if err != nil {
			return err
		}
		passive, err := ftpsPassiveRange(*ftpsPassivePorts, *ftpsPassiveExposed, *ftpsPublicHost, host)
		if err != nil {
			return err
		}
		var as3 []ftpsd.AS3Route
		if *requestFile != "" {
			// The AS3 route file holds references and pins, never key values.
			f, err := os.Open(*requestFile)
			if err != nil {
				return errors.New("cannot read the AS3 route configuration")
			}
			as3, err = ftpsd.LoadAS3Config(f)
			f.Close()
			if err != nil {
				return errors.New("AS3 route configuration is invalid: check names, folders, references and SHA-256 pins")
			}
		}
		db, err := store.Open(ctx, *dsn)
		if err != nil {
			return err
		}
		defer db.Pool.Close()
		disk, err := custody.Open(*storage)
		if err != nil {
			return err
		}
		defer disk.Close()
		defer tendStore(ctx, db, disk, slog.New(slog.NewJSONHandler(os.Stderr, nil)))()
		service, err := ftpsd.New(&custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: *maxStored, NamespaceMaxEntries: *namespaceMax, UploadCheckpointBytes: *checkpointBytes, UploadExpiry: time.Duration(*uploadExpiry) * time.Second}, ftpsd.Options{Identity: identity, Implicit: *ftpsImplicit, EnableActive: *ftpsActive, MaxConnections: *ftpsConnections, MaxWriters: *ftpsWriters, ListLimit: *ftpsList, SessionLimit: *ftpsSession, IdleLimit: *ftpsIdle, Plain: plain, AS3: as3, Passive: passive, ProxyFrom: *from, ActiveRelay: *ftpsActiveRelay})
		if err != nil {
			return err
		}
		listener, err := net.Listen("tcp", *listen)
		if err != nil {
			return errors.New("cannot open FTPS listener")
		}
		defer listener.Close()
		stop, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer cancel()
		// SIGHUP reloads the certificate for new control sessions; a session
		// already open keeps its certificate for its data connections.
		reloadCertificateOnHangup(stop, "serve-ftps", identity, slog.New(slog.NewJSONHandler(os.Stderr, nil)), *listenerMetrics, *cert)
		fmt.Println("freightctl FTPS custody listening on", listener.Addr().String(), "(TLS1.3 session-bound data; development profile)")
		if plain != nil {
			fmt.Fprintln(os.Stderr, "freightctl WARNING: plain FTP compatibility ("+ftpsd.PlainProfile+") is on for", *plainNetworks+". Clients there may send passwords and files unencrypted; only folder-confined read/list/write/manage_paths credentials can log in that way.")
		}
		return service.Serve(stop, listener)
	case "serve-sftp":
		host, _, err := net.SplitHostPort(*listen)
		if err != nil {
			return errors.New("invalid listen address")
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return errors.New("development SFTP profile requires numeric loopback")
		}
		if *maxFile < 1 || *maxFile > 1<<30 || *maxStored < *maxFile || *namespaceMax < 1 {
			return errors.New("invalid file, storage or namespace budget")
		}
		if *sshSession <= 0 || *sshSession > 24*time.Hour || *sshIdle <= 0 || *sshIdle > *sshSession {
			return errors.New("SSH time budgets must be positive, idle within session, session at most 24 hours")
		}
		db, err := store.Open(ctx, *dsn)
		if err != nil {
			return err
		}
		defer db.Pool.Close()
		disk, err := custody.Open(*storage)
		if err != nil {
			return err
		}
		defer disk.Close()
		defer tendStore(ctx, db, disk, slog.New(slog.NewJSONHandler(os.Stderr, nil)))()
		service, err := sftpd.New(&custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: *maxStored, NamespaceMaxEntries: *namespaceMax, UploadCheckpointBytes: *checkpointBytes, UploadExpiry: time.Duration(*uploadExpiry) * time.Second}, sftpd.Limits{Connections: *sshConnections, Writers: *sshWriters})
		if err != nil {
			return err
		}
		listener, err := listenTCP(*listen, *from)
		if err != nil {
			return errors.New("cannot open SFTP listener")
		}
		defer listener.Close()
		stop, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer cancel()
		fmt.Println("freightctl SFTP custody listening on", *listen, "(integrity-only; not production qualified)")
		sshOptions := secure.SSHOptions{HostKeyFile: *sshHost, TransitionHostKeyFiles: sshTransition, AnnouncedHostKeyFiles: sshAnnounce, Admit: service.Admit, SessionLimit: *sshSession, IdleLimit: *sshIdle}
		// Name the host keys served, so an operator can compare them with
		// the keys partners pinned for the old server.
		if fingerprints, err := secure.HostKeyFingerprints(sshOptions); err == nil {
			for _, fingerprint := range fingerprints {
				fmt.Println("freightctl SFTP host key", fingerprint)
			}
		}
		if fingerprints, err := secure.AnnouncedHostKeyFingerprints(sshOptions); err == nil {
			for _, fingerprint := range fingerprints {
				fmt.Println("freightctl SFTP announced host key", fingerprint)
			}
		}
		if *legacySCP {
			sshOptions.LegacySCP = service.LegacySCP
		}
		authorize := secure.SSHAuthorizer(db.AllowSSHKey)
		if *sftpAliasScope != "" {
			aliasTenant, aliasPartner, ok := strings.Cut(*sftpAliasScope, "/")
			if !ok || !store.ValidID(aliasTenant) || !store.ValidID(aliasPartner) {
				return errors.New("--sftp-login-alias-scope must be tenant-uuid/partner-uuid")
			}
			authorize = db.AllowSSHKeyWithAliases(aliasTenant, aliasPartner)
		}
		return secure.ServeSFTP(stop, listener, sshOptions, authorize, service.Session)
	case "serve", "serve-as2", "serve-as2-mdn", "serve-as4", "serve-as4-pull":
		if *namespaceMax < 1 {
			return errors.New("namespace entry budget must be positive")
		}
		host, _, err := net.SplitHostPort(*listen)
		if err != nil {
			return errors.New("invalid listen address")
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return errors.New("initial development profile requires a numeric loopback listen address")
		}
		if *maxFile < 1 || *maxFile > 1<<30 || *maxStored < *maxFile {
			return errors.New("file limit must be 1 byte to 1 GiB; custody quota must cover one file")
		}
		db, err := store.Open(ctx, *dsn)
		if err != nil {
			return err
		}
		defer db.Pool.Close()
		disk, err := custody.Open(*storage)
		if err != nil {
			return err
		}
		defer disk.Close()
		secret, err := secure.ReadSecret(*key, 16384)
		if err != nil {
			return err
		}
		secret.Close()
		// The certificate and key are loaded once here and again on each
		// SIGHUP, so they can be replaced without a restart.
		serving, err := secure.LoadServingCertificate(*cert, *key)
		if err != nil {
			return errors.New("HTTPS certificate and key do not form a usable pair; verify the TLS references")
		}
		service := &custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: *maxStored, ReconcileMaxBytes: *reconcileBytes, NamespaceMaxEntries: *namespaceMax, UploadCheckpointBytes: *checkpointBytes, UploadExpiry: time.Duration(*uploadExpiry) * time.Second, Exchanges: exchangeSettings}
		var logs slog.Handler
		switch *logFormat {
		case "json":
			logs = slog.NewJSONHandler(os.Stderr, nil)
		case "text":
			logs = slog.NewTextHandler(os.Stderr, nil)
		case "off":
			logs = slog.DiscardHandler
		default:
			return errors.New("log format must be json, text or off")
		}
		defer tendStore(ctx, db, disk, slog.New(logs))()
		var handler http.Handler
		switch args[0] {
		case "serve-as2":
			handler, err = configureAS2Receiver(ctx, service, *tenant, *partner, *token, *requestFile)
		case "serve-as4":
			handler, err = configureAS4Receiver(ctx, service, *tenant, *partner, *token, *requestFile)
		case "serve-as4-pull":
			handler, err = configureAS4Offer(service, *tenant, *partner, *token, *requestFile)
		case "serve-as2-mdn":
			handler, err = configureAS2Callback(ctx, service, *tenant, *partner, *token, *deliveryID, *deliveryHash)
		default:
			audits := &audit.Service{DB: db, KeyFile: *auditKey, MaxEvents: *auditMaxEvents, MaxBytes: *auditMaxBytes}
			options := api.Options{AssistanceEnabled: *aiEnabled, MaxRequests: *maxRequests, BrowserSessionLifetime: time.Duration(*browserSessionSeconds) * time.Second, Logger: slog.New(logs)}
			if *mfaPreviousKeyFile != "" && *mfaKeyFile == "" {
				return errors.New("-mfa-previous-key-file needs -mfa-key-file, the key that replaces it")
			}
			if *mfaKeyFile != "" {
				key, err := secure.LoadMFAKeys(*mfaKeyFile, *mfaPreviousKeyFile)
				if err != nil {
					return err
				}
				defer key.Close()
				options.MFAKey = key
			}
			if *oidcConfig != "" {
				if options.OIDC, err = loadOIDC(*oidcConfig, db); err != nil {
					return err
				}
			}
			if *oidcExchangeConfig != "" {
				if options.OIDCExchange, err = loadOIDCExchange(*oidcExchangeConfig, db); err != nil {
					return err
				}
			}
			if *ldapConfig != "" {
				if options.LDAP, err = loadLDAP(*ldapConfig, db); err != nil {
					return err
				}
			}
			if *samlConfig != "" {
				if options.SAML, err = loadSAML(*samlConfig, db); err != nil {
					return err
				}
			}
			if *radiusConfig != "" {
				if options.RADIUS, err = loadRADIUS(*radiusConfig, db); err != nil {
					return err
				}
			}
			if *passkeyOrigin != "" {
				if options.PasskeyOrigin, err = store.NewPasskeyOrigin(*passkeyOrigin); err != nil {
					return errors.New("-passkey-origin must be this server's https origin with a host name and no path, such as https://files.example.com: browsers refuse passkeys on bare IP addresses (see docs/mfa.md)")
				}
			}
			if *linkMailConfig != "" {
				if options.LinkMail, err = notify.LoadLinkMail(*linkMailConfig); err != nil {
					return errors.New("-link-mail-config is invalid: see docs/shares.md for its fields")
				}
			}
			if *otlpEndpoint != "" {
				exporter, err := newSpanExporter(*otlpEndpoint, *otlpCA)
				if err != nil {
					return err
				}
				defer exporter.Close()
				options.Spans = exporter
			}
			if *metricsToken != "" {
				if options.MetricsTokenDigest, err = metricsTokenDigest(*metricsToken); err != nil {
					return err
				}
			}
			// Report the presented certificate's expiry on /metrics, read on
			// each scrape so a reloaded certificate is reported.
			options.CertificateNotAfter = serving.NotAfter
			handler = api.NewWithOptions(service, audits, options)
		}
		if err != nil {
			return err
		}
		server := &http.Server{Addr: *listen, Handler: handler, TLSConfig: serving.TLSConfig(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 90 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024, ErrorLog: slog.NewLogLogger(logs, slog.LevelWarn)}
		stop, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer cancel()
		go func() {
			<-stop.Done()
			shutdown, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			_ = server.Shutdown(shutdown)
		}()
		// SIGHUP reloads the certificate and key from the same paths: open
		// sessions keep theirs and new handshakes get the new one.
		reloadCertificateOnHangup(stop, args[0], serving, slog.New(logs), *listenerMetrics, *cert)
		if args[0] != "serve" {
			protocol := "AS2"
			if args[0] == "serve-as4" || args[0] == "serve-as4-pull" {
				protocol = "AS4"
			}
			listener, listenErr := listenTCP(*listen, *from)
			if listenErr != nil {
				return errors.New("cannot open " + protocol + " HTTPS listener")
			}
			defer listener.Close()
			fmt.Println("freightctl "+protocol+" receiver listening on", listener.Addr())
			err = server.ServeTLS(listener, "", "")
		} else {
			listener, listenErr := listenTCP(*listen, *from)
			if listenErr != nil {
				return errors.New("HTTPS listener failed; verify address and TLS references")
			}
			defer listener.Close()
			fmt.Println("freightctl HTTPS custody listening on", *listen, "(selected intake policy controls acceptance; development profile)")
			err = server.ServeTLS(listener, "", "")
		}
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("HTTPS listener failed; verify address and TLS references")
	default:
		return errors.New("unknown command; use --help")
	}
}

func writeArtifact(path string, value any) error {
	directory := filepath.Dir(path)
	f, err := protectedfs.CreateExclusive(filepath.Join(directory, ".freightctl-artifact-"+secure.NewID()))
	if err != nil {
		return errors.New("cannot stage artifact in output directory")
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(value); err != nil {
		return err
	}
	if err = protectedfs.SealReadOnly(f); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Link(f.Name(), path); err != nil {
		return errors.New("cannot publish new artifact without overwriting; verify output path and filesystem hard-link support")
	}
	if err = os.Remove(f.Name()); err != nil {
		return err
	}
	d, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer d.Close()
	return durablefs.SyncDirectory(d)
}

// metricsTokenDigest reads a scrape token and keeps only its SHA-256. The
// token must be 32 to 512 printable non-space ASCII bytes, so a scraper's
// credentials file and the server agree byte for byte.
func metricsTokenDigest(path string) (string, error) {
	secret, err := secure.ReadSecret(path, 512)
	if err != nil {
		return "", errors.New("metrics token must be a protected regular file of at most 512 bytes")
	}
	defer secret.Close()
	if len(secret.Bytes) < 32 {
		return "", errors.New("metrics token must be at least 32 bytes; create one with freightctl token --token-file")
	}
	for _, c := range secret.Bytes {
		if c <= ' ' || c > '~' {
			return "", errors.New("metrics token must be printable ASCII without spaces or line breaks")
		}
	}
	return secure.Digest(secret.Bytes), nil
}

// newSpanExporter trusts system roots plus an optional PEM bundle. The CA file
// is public material, read with a size bound.
func newSpanExporter(endpoint, caFile string) (*otlp.Exporter, error) {
	if err := otlp.ValidateEndpoint(endpoint); err != nil {
		return nil, err
	}
	tlsConfig := secure.TLSConfig()
	if caFile != "" {
		f, err := os.Open(caFile)
		if err != nil {
			return nil, errors.New("cannot open OTLP CA file")
		}
		defer f.Close()
		pemBytes, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err != nil {
			return nil, errors.New("cannot read OTLP CA file")
		}
		if tlsConfig, err = secure.TLSConfigWithRoots(pemBytes); err != nil {
			return nil, errors.New("OTLP CA file holds no PEM certificate")
		}
	}
	return otlp.New(endpoint, "freightctl", &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig, Proxy: nil, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second}})
}

// repeatedFlag collects a flag given more than once, in order.
type repeatedFlag []string

func (r *repeatedFlag) String() string { return strings.Join(*r, ",") }
func (r *repeatedFlag) Set(value string) error {
	if value == "" {
		return errors.New("an empty value")
	}
	*r = append(*r, value)
	return nil
}

// ftpsPassiveRange reads the fixed passive port options: "FIRST-LAST" the
// server listens on, the first port clients are told (a gateway or NAT may
// map them) and the address PASV replies name.
func ftpsPassiveRange(ports string, exposed int, public, listenHost string) (*ftpsd.PassiveRange, error) {
	if ports == "" {
		if exposed != 0 || public != "" {
			return nil, errors.New("-ftps-passive-exposed and -ftps-public-host need -ftps-passive-ports")
		}
		return nil, nil
	}
	first, last, ok := strings.Cut(ports, "-")
	a, errA := strconv.Atoi(first)
	b, errB := strconv.Atoi(last)
	if !ok || errA != nil || errB != nil || b < a {
		return nil, errors.New("-ftps-passive-ports must be FIRST-LAST")
	}
	if exposed == 0 {
		exposed = a
	}
	if public == "" {
		public = listenHost
	}
	r := &ftpsd.PassiveRange{Host: public, Exposed: exposed, Listened: a, Count: b - a + 1}
	if ip := net.ParseIP(public); ip == nil || ip.To4() == nil || r.Count > ftpsd.MaxPassivePorts || a < 1024 || b > 65535 || exposed < 1024 || exposed+r.Count-1 > 65535 {
		return nil, errors.New("FTPS passive ports must be 1024-65535, at most 64, with an IPv4 public host")
	}
	return r, nil
}

// cidrList reads comma-separated networks; empty is none.
func cidrList(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	if s == "" {
		return nil, nil
	}
	for _, part := range strings.Split(s, ",") {
		_, n, err := net.ParseCIDR(strings.TrimSpace(part))
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}
