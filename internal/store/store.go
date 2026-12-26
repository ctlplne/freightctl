package store

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

//go:embed 002_event_binding.sql
var eventBinding string

//go:embed 003_event_bounds.sql
var eventBounds string

//go:embed 004_namespace.sql
var namespaceSchema string

//go:embed 005_uploads.sql
var uploadSchema string

//go:embed 006_upload_storage.sql
var uploadStorageSchema string

//go:embed 007_deliveries.sql
var deliverySchema string

//go:embed 008_workflows.sql
var workflowSchema string

//go:embed 009_assistance.sql
var assistanceSchema string

//go:embed 010_intake.sql
var intakeSchema string

//go:embed 011_pgp.sql
var pgpSchema string

//go:embed 012_encryption.sql
var encryptionSchema string

//go:embed 013_scanners.sql
var scannerSchema string

//go:embed 014_browser_sessions.sql
var browserSessionSchema string

//go:embed 015_browser_commands.sql
var browserCommandSchema string

//go:embed 016_accounts.sql
var accountSchema string

//go:embed 017_installation.sql
var installationSchema string

//go:embed 018_partners.sql
var partnerSchema string

//go:embed 019_onboarding.sql
var onboardingSchema string

//go:embed 020_onboarding_probes.sql
var onboardingProbesSchema string

//go:embed 021_file_rechecks.sql
var rechecksSchema string

//go:embed 022_onboarding_tests.sql
var onboardingTestsSchema string

//go:embed 023_onboarding_releases.sql
var onboardingReleasesSchema string

//go:embed 024_onboarding_handoffs.sql
var onboardingHandoffsSchema string

//go:embed 025_prepublication_handoffs.sql
var prepublicationHandoffsSchema string

//go:embed 026_onboarding_observations.sql
var onboardingObservationsSchema string

//go:embed 027_onboarding_approvals.sql
var onboardingApprovalsSchema string

//go:embed 028_outbound_dispatch_approvals.sql
var outboundDispatchApprovalsSchema string

//go:embed 029_workflow_schedules.sql
var workflowSchedulesSchema string

//go:embed 030_workflow_collections.sql
var workflowCollectionsSchema string

//go:embed 031_scheduled_collections.sql
var scheduledCollectionsSchema string

//go:embed 032_bounded_workflow_programs.sql
var boundedWorkflowProgramsSchema string

//go:embed 033_collection_routing.sql
var collectionRoutingSchema string

//go:embed 034_collection_handoffs.sql
var collectionHandoffsSchema string

//go:embed 035_collection_successors.sql
var collectionSuccessorsSchema string

//go:embed 036_ftps_delivery.sql
var ftpsDeliverySchema string

//go:embed 037_ftps_workflows.sql
var ftpsWorkflowSchema string

//go:embed 038_ftps_programs.sql
var ftpsProgramSchema string

//go:embed 039_ftps_encryption.sql
var ftpsEncryptionSchema string

//go:embed 040_ftps_collections.sql
var ftpsCollectionsSchema string

//go:embed 041_exchange_endpoints.sql
var exchangeEndpointsSchema string

//go:embed 042_artifact_exchanges.sql
var artifactExchangesSchema string

//go:embed 043_exchange_closures.sql
var exchangeClosuresSchema string

//go:embed 044_outgoing_exchange_history.sql
var outgoingExchangeHistorySchema string

//go:embed 045_exchange_copy.sql
var exchangeCopySchema string

//go:embed 046_audit_history.sql
var auditHistorySchema string

//go:embed 047_json_record_intake.sql
var jsonRecordIntakeSchema string

//go:embed 048_fixed_width_intake.sql
var fixedWidthIntakeSchema string

//go:embed 049_xml_record_intake.sql
var xmlRecordIntakeSchema string

//go:embed 050_xlsx_record_intake.sql
var xlsxRecordIntakeSchema string

//go:embed 051_record_projections.sql
var recordProjectionsSchema string

//go:embed 052_scoped_projections.sql
var scopedProjectionsSchema string

//go:embed 053_processing_workflows.sql
var processingWorkflowsSchema string

//go:embed 054_processing_reviews.sql
var processingReviewsSchema string

//go:embed 055_processing_output_policies.sql
var processingOutputPoliciesSchema string

//go:embed 056_producer_projection_outputs.sql
var producerProjectionOutputsSchema string

//go:embed 057_composed_producer_sources.sql
var composedProducerSourcesSchema string

//go:embed 058_processing_schedules.sql
var processingSchedulesSchema string

//go:embed 059_processing_proposals.sql
var processingProposalsSchema string

//go:embed 060_authority_read_fence.sql
var authorityReadFenceSchema string

//go:embed 061_local_collection_source.sql
var localCollectionSourceSchema string

//go:embed 062_local_collection_calendar.sql
var localCollectionCalendarSchema string

//go:embed 063_namespace_properties.sql
var namespacePropertiesSchema string

//go:embed 064_dav_collection_source.sql
var davCollectionSourceSchema string

//go:embed 065_dav_basic_collection_source.sql
var davBasicCollectionSourceSchema string

//go:embed 066_dav_delivery.sql
var davDeliverySchema string

//go:embed 067_operator_connection_provisioning.sql
var operatorConnectionSchema string

//go:embed 068_exchange_integrity_reports.sql
var exchangeIntegrityReportsSchema string

//go:embed 069_as2_prepared_messages.sql
var as2PreparedMessagesSchema string

//go:embed 070_as2_delivery.sql
var as2DeliverySchema string

//go:embed 071_as2_receipt_captures.sql
var as2ReceiptCapturesSchema string

//go:embed 072_as2_inbound.sql
var as2InboundSchema string

//go:embed 073_as2_callback.sql
var as2CallbackSchema string

//go:embed 074_as2_async_request.sql
var as2AsyncRequestSchema string

//go:embed 075_as2_inbound_callbacks.sql
var as2InboundCallbacksSchema string

//go:embed 076_as2_callback_outcomes.sql
var as2CallbackOutcomesSchema string

//go:embed 077_as2_inbound_rejections.sql
var as2InboundRejectionsSchema string

//go:embed 078_as2_rejected_callbacks.sql
var as2RejectedCallbacksSchema string

//go:embed 079_as2_contracted_replay.sql
var as2ContractedReplaySchema string

//go:embed 080_as2_receipt_rollover.sql
var as2ReceiptRolloverSchema string

//go:embed 081_as2_outbound_enveloped_data.sql
var as2OutboundEnvelopedDataSchema string

//go:embed 082_as2_canonical_negative_mdn.sql
var as2CanonicalNegativeMDNSchema string

//go:embed 083_activity_report_definitions.sql
var activityReportDefinitionsSchema string

//go:embed 084_activity_report_schedules.sql
var activityReportSchedulesSchema string

//go:embed 085_activity_report_due_claims.sql
var activityReportDueClaimsSchema string

//go:embed 086_activity_report_results.sql
var activityReportResultsSchema string

//go:embed 087_file_retention.sql
var fileRetentionSchema string

//go:embed 088_account_mfa.sql
var accountMFASchema string

//go:embed 089_file_shares.sql
var fileSharesSchema string

//go:embed 090_file_packages.sql
var filePackagesSchema string

//go:embed 091_guest_accounts.sql
var guestAccountsSchema string

//go:embed 092_secure_forms.sql
var secureFormsSchema string

//go:embed 093_jetstream_delivery.sql
var jetstreamDeliverySchema string

//go:embed 094_as1_delivery.sql
var as1DeliverySchema string

//go:embed 095_as3_delivery.sql
var as3DeliverySchema string

//go:embed 097_s3_delivery.sql
var s3DeliverySchema string

//go:embed 098_azure_blob_delivery.sql
var azureBlobDeliverySchema string

//go:embed 099_gcs_delivery.sql
var gcsDeliverySchema string

//go:embed 100_smb_delivery.sql
var smbDeliverySchema string

//go:embed 101_as4_delivery.sql
var as4DeliverySchema string

//go:embed 102_as4_inbound.sql
var as4InboundSchema string

//go:embed 103_agents.sql
var agentsSchema string

//go:embed 104_agent_jobs.sql
var agentJobsSchema string

//go:embed 105_agent_updates.sql
var agentUpdatesSchema string

//go:embed 106_agent_job_schedules.sql
var agentJobSchedulesSchema string

//go:embed 107_as4_inbound_gzip.sql
var as4InboundGzipSchema string

//go:embed 108_oftp_inbound.sql
var oftpInboundSchema string

//go:embed 109_oftp2_delivery.sql
var oftp2DeliverySchema string

//go:embed 110_segmented_uploads.sql
var segmentedUploadsSchema string

//go:embed 111_secure_mail.sql
var secureMailSchema string

//go:embed 112_as4_send_gzip.sql
var as4SendGzipSchema string

//go:embed 113_as4_inbound_pull.sql
var as4InboundPullSchema string

//go:embed 114_as4_pull_offer.sql
var as4PullOfferSchema string

//go:embed 115_migration_waves.sql
var migrationWavesSchema string

//go:embed 116_migration_wave_root_target.sql
var migrationWaveRootTargetSchema string

//go:embed 117_sftp_login_aliases.sql
var sftpLoginAliasesSchema string

//go:embed 118_file_notifications.sql
var fileNotificationsSchema string

//go:embed 119_oftp_inbound_compressed.sql
var oftpInboundCompressedSchema string

//go:embed 120_oftp_inbound_signed.sql
var oftpInboundSignedSchema string

//go:embed 121_oftp2_send_compressed.sql
var oftp2SendCompressedSchema string

//go:embed 122_oftp2_send_signed.sql
var oftp2SendSignedSchema string

//go:embed 123_oftp_inbound_encrypted.sql
var oftpInboundEncryptedSchema string

//go:embed 124_oftp_responses_follow_checks.sql
var oftpResponsesFollowChecksSchema string

//go:embed 125_notification_mail.sql
var notificationMailSchema string

//go:embed 126_oftp_inbound_records.sql
var oftpInboundRecordsSchema string

//go:embed 127_oftp_inbound_enveloped_records.sql
var oftpInboundEnvelopedRecordsSchema string

//go:embed 128_oftp_inbound_layered.sql
var oftpInboundLayeredSchema string

//go:embed 129_oftp2_send_signed_compressed.sql
var oftp2SendSignedCompressedSchema string

//go:embed 130_oftp2_send_encrypted.sql
var oftp2SendEncryptedSchema string

//go:embed 131_oftp2_send_authentication.sql
var oftp2SendAuthenticationSchema string

//go:embed 132_as4_inbound_encrypted.sql
var as4InboundEncryptedSchema string

//go:embed 133_as4_send_encrypted.sql
var as4SendEncryptedSchema string

//go:embed 134_oftp2_send_records.sql
var oftp2SendRecordsSchema string

//go:embed 135_as4_pull_encrypted.sql
var as4PullEncryptedSchema string

//go:embed 136_as4_send_callback.sql
var as4SendCallbackSchema string

//go:embed 137_oftp_inbound_routed.sql
var oftpInboundRoutedSchema string

//go:embed 138_oftp2_send_routed.sql
var oftp2SendRoutedSchema string

//go:embed 139_pesit_inbound.sql
var pesitInboundSchema string

//go:embed 140_pesit_delivery.sql
var pesitDeliverySchema string

//go:embed 141_pesit_send_resume.sql
var pesitSendResumeSchema string

//go:embed 142_pesit_pull.sql
var pesitPullSchema string

//go:embed 143_pesit_serve_read.sql
var pesitServeReadSchema string

//go:embed 144_pesit_messages.sql
var pesitMessagesSchema string

//go:embed 145_msgraph_drive_delivery.sql
var graphDriveDeliverySchema string

//go:embed 146_msgraph_collection_source.sql
var graphCollectionSourceSchema string

//go:embed 147_remote_collection_calendar.sql
var remoteCollectionCalendarSchema string

//go:embed 148_account_renewal.sql
var accountRenewalSchema string

//go:embed 149_person_renewal.sql
var personRenewalSchema string

//go:embed 150_guest_registration.sql
var guestRegistrationSchema string

//go:embed 151_partner_branding.sql
var partnerBrandingSchema string

//go:embed 152_account_templates.sql
var accountTemplatesSchema string

//go:embed 153_account_groups.sql
var accountGroupsSchema string

//go:embed 154_template_groups.sql
var templateGroupsSchema string

//go:embed 155_account_inactivity.sql
var accountInactivitySchema string

//go:embed 156_reserved_object_reconciliation.sql
var reservedObjectReconciliationSchema string

//go:embed 157_reserved_drive_reconciliation.sql
var reservedDriveReconciliationSchema string

//go:embed 158_attention_digests.sql
var attentionDigestsSchema string

//go:embed 159_as2_receiver_certificate.sql
var as2ReceiverCertificateSchema string

//go:embed 160_as4_receiver_certificate.sql
var as4ReceiverCertificateSchema string

//go:embed 161_jetstream_receiver_certificate.sql
var jetstreamReceiverCertificateSchema string

//go:embed 162_oftp2_pesit_receiver_certificate.sql
var oftp2PeSITReceiverCertificateSchema string

//go:embed 163_object_store_receiver_certificate.sql
var objectStoreReceiverCertificateSchema string

//go:embed 164_as3_receiver_certificate.sql
var as3ReceiverCertificateSchema string

//go:embed 165_attention_digest_sections.sql
var attentionDigestSectionsSchema string

//go:embed 166_graph_receiver_certificate.sql
var graphReceiverCertificateSchema string

//go:embed 167_account_notice_addresses.sql
var accountNoticeAddressesSchema string

//go:embed 168_account_stop_notices.sql
var accountStopNoticesSchema string

//go:embed 169_attention_stop_notices.sql
var attentionStopNoticesSchema string

//go:embed 170_migration_comparisons.sql
var migrationComparisonsSchema string

//go:embed 171_template_account_receipts.sql
var templateAccountReceiptsSchema string

//go:embed 172_migration_freeze_windows.sql
var migrationFreezeWindowsSchema string

//go:embed 173_partner_automation_pause.sql
var partnerAutomationPauseSchema string

//go:embed 174_account_group_inactivity.sql
var accountGroupInactivitySchema string

//go:embed 175_as1_receiver_certificate.sql
var as1ReceiverCertificateSchema string

//go:embed 176_active_delivery_cancellation.sql
var activeDeliveryCancellationSchema string

//go:embed 177_namespace_owner_change.sql
var namespaceOwnerChangeSchema string

//go:embed 178_restore_hold.sql
var restoreHoldSchema string

//go:embed 179_restore_acknowledgement.sql
var restoreAcknowledgementSchema string

//go:embed 180_mfa_rekey.sql
var mfaRekeySchema string

//go:embed 181_share_resume.sql
var shareResumeSchema string

//go:embed 182_form_passcode.sql
var formPasscodeSchema string

//go:embed 183_pin_search_path.sql
var pinSearchPathSchema string

//go:embed 184_share_mail.sql
var shareMailSchema string

//go:embed 185_guest_invitation_mail.sql
var invitationMailSchema string

//go:embed 186_package_mail.sql
var packageMailSchema string

//go:embed 187_form_mail.sql
var formMailSchema string

//go:embed 188_passkeys.sql
var passkeysSchema string

//go:embed 189_package_second_approver.sql
var packageSecondApproverSchema string

//go:embed 190_package_resume.sql
var packageResumeSchema string

//go:embed 191_upload_piece_reclaim.sql
var uploadPieceReclaimSchema string

//go:embed 192_upload_expiry.sql
var uploadExpirySchema string

//go:embed 193_form_held_files.sql
var formHeldFilesSchema string

//go:embed 194_writer_checks_keep_their_plan.sql
var writerChecksPlanSchema string

//go:embed 195_intake_operators.sql
var intakeOperatorsSchema string

//go:embed 196_form_upload_resume.sql
var formUploadResumeSchema string

//go:embed 197_retention_sees_every_check.sql
var retentionChecksSchema string

//go:embed 198_namespace_sizes.sql
var namespaceSizesSchema string

//go:embed 199_windows_references.sql
var windowsReferencesSchema string

//go:embed 200_files_in_use_by_index.sql
var filesInUseSchema string

//go:embed 201_refused_files_expire.sql
var refusedFilesSchema string

//go:embed 202_tenant_storage_limits.sql
var tenantStorageLimitsSchema string

//go:embed 203_partner_storage_limits.sql
var partnerStorageLimitsSchema string

//go:embed 204_attention_storage_section.sql
var attentionStorageSectionSchema string

//go:embed 205_partner_storage_rules.sql
var partnerStorageRulesSchema string

//go:embed 206_link_grace.sql
var linkGraceSchema string

//go:embed 207_network_rules.sql
var networkRulesSchema string

//go:embed 208_patient_deliveries.sql
var patientDeliveriesSchema string

//go:embed 209_long_attempts.sql
var longAttemptsSchema string

//go:embed 210_named_servers.sql
var namedServersSchema string

//go:embed 211_workflow_receivers.sql
var workflowReceiversSchema string

//go:embed 212_operators.sql
var operatorsSchema string

//go:embed 213_patient_collections.sql
var patientCollectionsSchema string

//go:embed 214_everybodys_calendars.sql
var everybodysCalendarsSchema string

//go:embed 215_ssh_keys_by_people.sql
var sshKeysByPeopleSchema string

//go:embed 216_ssh_key_receipts.sql
var sshKeyReceiptsSchema string

//go:embed 096_icap_scanner.sql
var icapScannerSchema string

var migrations = []string{schema, eventBinding, eventBounds, namespaceSchema, uploadSchema, uploadStorageSchema, deliverySchema, workflowSchema, assistanceSchema, intakeSchema, pgpSchema, encryptionSchema, scannerSchema, browserSessionSchema, browserCommandSchema, accountSchema, installationSchema, partnerSchema, onboardingSchema, onboardingProbesSchema, rechecksSchema, onboardingTestsSchema, onboardingReleasesSchema, onboardingHandoffsSchema, prepublicationHandoffsSchema, onboardingObservationsSchema, onboardingApprovalsSchema, outboundDispatchApprovalsSchema, workflowSchedulesSchema, workflowCollectionsSchema, scheduledCollectionsSchema, boundedWorkflowProgramsSchema, collectionRoutingSchema, collectionHandoffsSchema, collectionSuccessorsSchema, ftpsDeliverySchema, ftpsWorkflowSchema, ftpsProgramSchema, ftpsEncryptionSchema, ftpsCollectionsSchema, exchangeEndpointsSchema, artifactExchangesSchema, exchangeClosuresSchema, outgoingExchangeHistorySchema, exchangeCopySchema, auditHistorySchema, jsonRecordIntakeSchema, fixedWidthIntakeSchema, xmlRecordIntakeSchema, xlsxRecordIntakeSchema, recordProjectionsSchema, scopedProjectionsSchema, processingWorkflowsSchema, processingReviewsSchema, processingOutputPoliciesSchema, producerProjectionOutputsSchema, composedProducerSourcesSchema, processingSchedulesSchema, processingProposalsSchema, authorityReadFenceSchema, localCollectionSourceSchema, localCollectionCalendarSchema, namespacePropertiesSchema, davCollectionSourceSchema, davBasicCollectionSourceSchema, davDeliverySchema, operatorConnectionSchema, exchangeIntegrityReportsSchema, as2PreparedMessagesSchema, as2DeliverySchema, as2ReceiptCapturesSchema, as2InboundSchema, as2CallbackSchema, as2AsyncRequestSchema, as2InboundCallbacksSchema, as2CallbackOutcomesSchema, as2InboundRejectionsSchema, as2RejectedCallbacksSchema, as2ContractedReplaySchema, as2ReceiptRolloverSchema, as2OutboundEnvelopedDataSchema, as2CanonicalNegativeMDNSchema, activityReportDefinitionsSchema, activityReportSchedulesSchema, activityReportDueClaimsSchema, activityReportResultsSchema, fileRetentionSchema, accountMFASchema, fileSharesSchema, filePackagesSchema, guestAccountsSchema, secureFormsSchema, jetstreamDeliverySchema, as1DeliverySchema, as3DeliverySchema, icapScannerSchema, s3DeliverySchema, azureBlobDeliverySchema, gcsDeliverySchema, smbDeliverySchema, as4DeliverySchema, as4InboundSchema, agentsSchema, agentJobsSchema, agentUpdatesSchema, agentJobSchedulesSchema, as4InboundGzipSchema, oftpInboundSchema, oftp2DeliverySchema, segmentedUploadsSchema, secureMailSchema, as4SendGzipSchema, as4InboundPullSchema, as4PullOfferSchema, migrationWavesSchema, migrationWaveRootTargetSchema, sftpLoginAliasesSchema, fileNotificationsSchema, oftpInboundCompressedSchema, oftpInboundSignedSchema, oftp2SendCompressedSchema, oftp2SendSignedSchema, oftpInboundEncryptedSchema, oftpResponsesFollowChecksSchema, notificationMailSchema, oftpInboundRecordsSchema, oftpInboundEnvelopedRecordsSchema, oftpInboundLayeredSchema, oftp2SendSignedCompressedSchema, oftp2SendEncryptedSchema, oftp2SendAuthenticationSchema, as4InboundEncryptedSchema, as4SendEncryptedSchema, oftp2SendRecordsSchema, as4PullEncryptedSchema, as4SendCallbackSchema, oftpInboundRoutedSchema, oftp2SendRoutedSchema, pesitInboundSchema, pesitDeliverySchema, pesitSendResumeSchema, pesitPullSchema, pesitServeReadSchema, pesitMessagesSchema, graphDriveDeliverySchema, graphCollectionSourceSchema, remoteCollectionCalendarSchema, accountRenewalSchema, personRenewalSchema, guestRegistrationSchema, partnerBrandingSchema, accountTemplatesSchema, accountGroupsSchema, templateGroupsSchema, accountInactivitySchema, reservedObjectReconciliationSchema, reservedDriveReconciliationSchema, attentionDigestsSchema, as2ReceiverCertificateSchema, as4ReceiverCertificateSchema, jetstreamReceiverCertificateSchema, oftp2PeSITReceiverCertificateSchema, objectStoreReceiverCertificateSchema, as3ReceiverCertificateSchema, attentionDigestSectionsSchema, graphReceiverCertificateSchema, accountNoticeAddressesSchema, accountStopNoticesSchema, attentionStopNoticesSchema, migrationComparisonsSchema, templateAccountReceiptsSchema, migrationFreezeWindowsSchema, partnerAutomationPauseSchema, accountGroupInactivitySchema, as1ReceiverCertificateSchema, activeDeliveryCancellationSchema, namespaceOwnerChangeSchema, restoreHoldSchema, restoreAcknowledgementSchema, mfaRekeySchema, shareResumeSchema, formPasscodeSchema, pinSearchPathSchema, shareMailSchema, invitationMailSchema, packageMailSchema, formMailSchema, passkeysSchema, packageSecondApproverSchema, packageResumeSchema, uploadPieceReclaimSchema, uploadExpirySchema, formHeldFilesSchema, writerChecksPlanSchema, intakeOperatorsSchema, formUploadResumeSchema, retentionChecksSchema, namespaceSizesSchema, windowsReferencesSchema, filesInUseSchema, refusedFilesSchema, tenantStorageLimitsSchema, partnerStorageLimitsSchema, attentionStorageSectionSchema, partnerStorageRulesSchema, linkGraceSchema, networkRulesSchema, patientDeliveriesSchema, longAttemptsSchema, namedServersSchema, workflowReceiversSchema, operatorsSchema, patientCollectionsSchema, everybodysCalendarsSchema, sshKeysByPeopleSchema, sshKeyReceiptsSchema}
var domainTables = []string{"tenants", "partners", "tenant_storage_limits", "partner_storage_limits", "partner_storage_rules", "link_grace_policies", "credentials", "events", "files", "idempotency", "namespace_entries", "namespace_sizes", "namespace_revisions", "namespace_commands", "ssh_keys", "upload_sessions", "upload_chunks", "upload_receipts", "upload_piece_reclaims", "delivery_intents", "delivery_receipts", "connection_revisions", "workflow_revisions", "workflow_runs", "workflow_steps", "workflow_receipts", "ai_profiles", "ai_jobs", "ai_receipts", "intake_policies", "file_checks", "check_receipts", "file_releases", "pgp_keys", "file_signatures", "delivery_ciphertexts", "scanner_profiles", "browser_sessions", "browser_commands", "account_revisions", "account_commands", "installation_enrollments", "tenant_administrators", "tenant_admin_commands", "partner_registrations", "onboarding_plans", "onboarding_commands", "onboarding_probes", "file_rechecks", "file_recheck_slots", "onboarding_tests", "onboarding_releases", "onboarding_dispatches", "onboarding_handoffs", "onboarding_observations", "onboarding_approval_policies", "onboarding_approval_reviews", "outbound_dispatch_policies", "outbound_dispatch_reviews", "workflow_schedules", "workflow_schedule_occurrences", "workflow_schedule_inputs", "workflow_collection_jobs", "workflow_collection_batches", "workflow_collection_inputs", "workflow_collection_file_gates", "workflow_schedule_arrivals", "workflow_collection_routing", "workflow_collection_handoffs", "exchange_endpoint_versions", "exchange_endpoint_commands", "exchange_endpoint_heads", "artifact_exchanges", "artifact_exchange_commands", "artifact_exchange_closures", "artifact_exchange_closure_commands", "record_projections", "record_projection_slots", "workflow_processing", "processing_workflow_reviews", "processing_output_policies", "processing_output_status", "processing_workflow_proposals", "artifact_exchange_integrity_reports", "as2_prepared_messages", "as2_receipt_captures", "as2_inbound_messages", "as2_inbound_callbacks", "activity_report_definitions", "activity_report_schedules", "activity_report_schedule_results", "retention_policies", "legal_holds", "file_deletions", "retention_commands", "account_mfa", "account_mfa_commands", "file_shares", "file_share_retrievals", "file_share_commands", "file_packages", "file_package_members", "file_package_retrievals", "file_package_commands", "guest_delegations", "guest_accounts", "guest_invitations", "guest_credentials", "guest_commands", "guest_registration_forms", "guest_registration_requests", "partner_branding", "account_templates", "account_groups", "secure_forms", "secure_form_submissions", "secure_form_commands", "agent_enrollments", "agents", "agent_presence", "agent_commands", "agent_jobs", "agent_job_schedules", "as4_inbound_messages", "as4_inbound_receipts", "oftp_inbound_files", "oftp_inbound_responses", "pesit_inbound_files", "pesit_outbound_collections", "pesit_messages", "account_inactivity_policies", "account_group_inactivity_policies", "account_activity", "attention_digests", "attention_digest_runs", "account_notice_addresses", "account_notice_settings", "account_stop_notices",
	"migration_waves", "notification_outbox", "notification_subscriptions", "oftp2_prepared_files", "oftp_outbound_responses", "secure_mail_attempts", "sftp_login_aliases",
	"migration_comparisons", "migration_comparison_differences", "template_account_receipts", "migration_freeze_windows", "partner_automation_pauses",
	"file_share_mails", "guest_invitation_mails", "file_package_mails", "secure_form_mails",
	"account_passkeys", "passkey_challenges", "passkey_commands", "ssh_key_commands",
	"package_approval_policies", "package_approval_policy_commands"}

// SchemaVersion lets maintenance compare a binary's target before connecting
// to the database; init applies every migration bundled with that binary.
func SchemaVersion() int { return len(migrations) }

var ErrUnauthorized = errors.New("unauthorized")

// ErrRestoreUnacknowledged: the database was restored from a backup and
// restore-hold has not run, so no delivery may start.
var ErrRestoreUnacknowledged = errors.New("this database was restored from a backup and no delivery may start until an operator runs freightctl restore-hold --admin-dsn-file <admin reference>")

// ErrTemporaryTables: the runtime role may create temporary tables in this
// database. A session's temporary tables are searched before public, and
// even before pg_catalog, for every table name written without a schema,
// and the guard triggers name their tables that way; so a runtime session
// that could CREATE TEMP TABLE events(...) would have the guards read its
// look-alike rows instead of the real ledger, like a forged page slipped in
// front of the book a clerk checks. freightctl never uses temporary tables.
var ErrTemporaryTables = errors.New("the runtime database role may create temporary tables in this database; run freightctl init (or freightctl restore-hold after a restore) with the administrator reference, which must own the database or be a superuser")

// ErrRuntimeCreate: the runtime role may create schemas (CREATE on the
// database) or objects in a schema. freightctl's sessions set their search
// path to public, but any session may set its own, for example back to the
// default "$user", public, where "$user" is a schema named after the role;
// so a runtime that could create that schema and an events table in it
// would shadow the real one the same way.
var ErrRuntimeCreate = errors.New("the runtime database role may create schemas or objects in this database; revoke CREATE on the database and on every schema from it and from PUBLIC (freightctl init does so for the database and the public schema)")
var ErrNotFound = errors.New("not found")
var ErrConflict = errors.New("idempotency key has different meaning")
var ErrLimit = errors.New("operation exceeds configured evidence bounds")
var ErrIsolation = errors.New("required database isolation is not active")
var ErrForbidden = errors.New("permission denied")
var ErrExists = errors.New("virtual path already exists")
var ErrState = errors.New("operation does not match the current resource state")
var ErrRevision = errors.New("resource revision changed")

var DefaultPermissions = []string{"read", "write", "list", "manage_paths", "inspect", "audit_read", "admin", "connections_manage", "deliver", "workflow_manage", "workflow_approve", "workflow_execute", "ai_manage", "ai_use", "ai_disclose", "intake_manage", "check_run", "check_release", "pgp_manage", "scanner_manage", "accounts_manage", "operate"}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ValidID(id string) bool { return uuidPattern.MatchString(id) }

// Scope carries selectors, not authority. Only trusted transport middleware may
// supply an SSH proof after the protocol library verifies its signature.
type Scope struct {
	Tenant, Partner, TokenHash string
	Actor, SSHKeyFingerprint   string
	// SSHKeyOffered says that a client has only offered this key and proven
	// nothing yet, so neither the key nor the account is in use.
	SSHKeyOffered                        bool
	AuthorityRevision                    int64
	SessionID                            string
	BrowserSessionID, BrowserSessionHash string
	// ShareSecretHash lets one share-link request see the share it names
	// before the creator's credential is known (file_shares.share_reader).
	ShareSecretHash string
	// CheckOwner is the account whose held file an account that manages
	// intake checks or releases, and WorkOwner the one whose approved
	// deliveries and runs an operator carries out (operator.go).
	CheckOwner, WorkOwner string
	// WorkFetches says that the work includes what calendars ask for: starting
	// runs, fetching files into the workspace and processing them. That takes
	// more of the owner's rights than sending.
	WorkFetches bool
	// Creator is the account that made the link this scope opens (ShareScope
	// and its siblings). TokenHash is then the credential the link was made
	// with and AuthorityRevision the authority it was made under; whether
	// both are still good is asked for the link, not for a sign-in
	// (link_grace.go).
	Creator string
}
type Store struct {
	Pool  *pgxpool.Pool
	fence *clusterFence
	// sending counts the files that this process sends right now.
	sending atomic.Int32
}
type File struct {
	ID      string `json:"id"`
	Size    int64  `json:"size_bytes"`
	SHA256  string `json:"sha256"`
	Policy  string `json:"policy"`
	EventID string `json:"accepted_event_id"`
}
type Event struct {
	ID         string          `json:"id"`
	ActorID    string          `json:"actor_id"`
	Kind       string          `json:"kind"`
	ResourceID string          `json:"resource_id"`
	Payload    json.RawMessage `json:"payload"`
	At         time.Time       `json:"happened_at"`
}
type Transaction struct {
	Tx                   pgx.Tx
	Scope                Scope
	Actor                string
	Permissions          []string
	Root                 string
	AuthorityRevision    int64
	ExpiresAt            *time.Time
	PendingFiles         map[string]bool
	lockedBrowserSession string
	// groups are the active account groups the actor belongs to, read once
	// at authentication.
	groups map[string]bool
	// useDue says the account's last-use stamp is over an hour old, so
	// this sign-in should renew it (account_inactivity.go).
	useDue bool
	// Operator is the account that signed in, when it acts for CheckOwner or
	// WorkOwner.
	Operator string
	// ownerHas are all rights of the owner in whose place it carries something
	// out. Permissions holds the few of them that it may use.
	ownerHas []string
}

// Connection strings are read from bounded protected references. pgx requires a string copy.
func connect(ctx context.Context, path string) (*pgxpool.Pool, error) {
	p, _, err := connectFenced(ctx, path, connections)
	return p, err
}

// connectFenced also returns the pool's cluster fence. A reference may list
// several hosts with target_session_attrs=read-write; every candidate host
// is checked against the fence before use.
func connectFenced(ctx context.Context, path string, most int32) (*pgxpool.Pool, *clusterFence, error) {
	secret, err := secure.ReadSecret(path, 4096)
	if err != nil {
		return nil, nil, err
	}
	defer secret.Close()
	cfg, err := pgxpool.ParseConfig(string(secret.Bytes))
	if err != nil {
		return nil, nil, errors.New("invalid database reference")
	}
	cfg.MaxConns = most
	cfg.MinConns = 0
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	markDatabaseSockets(&cfg.ConnConfig.Config)
	cfg.ConnConfig.RuntimeParams["application_name"] = "freightctl"
	cfg.ConnConfig.RuntimeParams["row_security"] = "on"
	cfg.ConnConfig.RuntimeParams["search_path"] = "public"
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "10000"
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "120000"
	fence := &clusterFence{commitWait: 10 * time.Second}
	cfg.ConnConfig.ValidateConnect = fence.validate(cfg.ConnConfig.ValidateConnect)
	cfg.ConnConfig.OnNotice = fence.notice
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, nil, errors.New("database unavailable")
	}
	if err = p.Ping(ctx); err != nil {
		p.Close()
		return nil, nil, errors.New("database unavailable")
	}
	return p, fence, nil
}

// connections is how many PostgreSQL connections one process opens at most.
const connections = 8

func Open(ctx context.Context, path string) (*Store, error) { return open(ctx, path, connections) }

// OpenToSend is Open for a process that sends this many files at once. Each
// needs up to three connections.
func OpenToSend(ctx context.Context, path string, files int) (*Store, error) {
	return open(ctx, path, max(connections, int32(3*files+2)))
}

func open(ctx context.Context, path string, most int32) (*Store, error) {
	p, fence, err := connectFenced(ctx, path, most)
	if err != nil {
		return nil, err
	}
	if _, err = verifyRuntime(ctx, p); err != nil {
		p.Close()
		return nil, err
	}
	return &Store{Pool: p, fence: fence}, nil
}

// verifyRuntime is the shared startup and readiness gate. It names the first
// failed check so readiness can say which dependency is not ready, without
// echoing database text that could carry private detail.
func verifyRuntime(ctx context.Context, p *pgxpool.Pool) (string, error) {
	var err error
	var unsafe, temporary, creates bool
	err = p.QueryRow(ctx, `SELECT r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member=r.oid) OR EXISTS (SELECT 1 FROM pg_class WHERE relnamespace='public'::regnamespace AND relowner=r.oid),
		has_database_privilege(r.oid,current_database(),'TEMPORARY'),`+runtimeCreates+` FROM pg_roles r WHERE rolname=current_user`).Scan(&unsafe, &temporary, &creates)
	if err != nil {
		return "database", errors.New("database unavailable")
	}
	if unsafe {
		return "runtime_role", errors.New("runtime database role must be non-owner without elevated privileges or memberships")
	}
	if temporary {
		return "runtime_role", ErrTemporaryTables
	}
	if creates {
		return "runtime_role", ErrRuntimeCreate
	}
	var protected int
	err = p.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relname=ANY($1) AND relrowsecurity AND relforcerowsecurity`, domainTables).Scan(&protected)
	if err != nil || protected != len(domainTables) {
		return "row_security", errors.New("runtime requires forced row security on every domain table")
	}
	rows, err := p.Query(ctx, `SELECT version,digest FROM freightctl_schema ORDER BY version`)
	if err != nil {
		return "schema", errors.New("database schema not initialized")
	}
	matched := 0
	for rows.Next() {
		var version int
		var digest string
		if err = rows.Scan(&version, &digest); err != nil {
			break
		}
		if version != matched+1 || version > len(migrations) || digest != secure.Digest([]byte(migrations[version-1])) {
			err = errors.New("database migration identity differs")
			break
		}
		matched++
	}
	rows.Close()
	if err != nil || rows.Err() != nil || matched != len(migrations) {
		return "schema", errors.New("database schema version or digest differs; run the matching administrative migrations")
	}
	// A check that could not run says the database is unavailable; only a
	// check that ran and answered "not isolated" names writer isolation.
	var writerSafe bool
	if err = p.QueryRow(ctx, writersSafe).Scan(&writerSafe); err != nil {
		return "database", errors.New("database unavailable")
	}
	if !writerSafe {
		return "writer_isolation", ErrIsolation
	}
	return "", nil
}

// Readiness reruns the startup gate on a live pool: role privileges, forced
// row security, exact migration identity and writer isolation.
func (s *Store) Readiness(ctx context.Context) (string, error) {
	if s == nil || s.Pool == nil {
		return "database", errors.New("database unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return verifyRuntime(ctx, s.Pool)
}

// Migrate is an explicit administrative operation, never run with runtime credentials.
func Migrate(ctx context.Context, adminPath, passwordPath string) error {
	p, err := connect(ctx, adminPath)
	if err != nil {
		return err
	}
	defer p.Close()
	password, err := secure.ReadSecret(passwordPath, 256)
	if err != nil {
		return err
	}
	defer password.Close()
	if len(password.Bytes) < 32 {
		return errors.New("runtime password must contain at least 32 bytes")
	}
	tx, err := p.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(721815033)`); err != nil {
		return err
	}
	var exists bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='freightctl_runtime')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		// PostgreSQL utility statements cannot bind a password parameter; quote as SQL literal.
		_, err = tx.Exec(ctx, `CREATE ROLE freightctl_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '`+strings.ReplaceAll(string(password.Bytes), "'", "''")+`'`)
		if err != nil {
			return errors.New("cannot create runtime role")
		}
	}
	if _, err = tx.Exec(ctx, `REVOKE CREATE ON SCHEMA public FROM PUBLIC; CREATE TABLE IF NOT EXISTS freightctl_schema(version integer PRIMARY KEY, digest text NOT NULL); GRANT SELECT ON freightctl_schema TO freightctl_runtime`); err != nil {
		return err
	}
	if err = revokeShadowing(ctx, tx); err != nil {
		return err
	}
	var latest int
	if err = tx.QueryRow(ctx, `SELECT coalesce(max(version),0) FROM freightctl_schema`).Scan(&latest); err != nil {
		return err
	}
	if latest > len(migrations) {
		return errors.New("database uses a newer schema; use a matching binary")
	}
	for index, migration := range migrations {
		var digest string
		err = tx.QueryRow(ctx, `SELECT digest FROM freightctl_schema WHERE version=$1`, index+1).Scan(&digest)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			if _, err = tx.Exec(ctx, migration); err != nil {
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) {
					return fmt.Errorf("migration %d failed at SQL byte %d: %w", index+1, pgErr.Position, err)
				}
				return fmt.Errorf("migration %d failed: %w", index+1, err)
			}
			if _, err = tx.Exec(ctx, `INSERT INTO freightctl_schema VALUES($1,$2)`, index+1, secure.Digest([]byte(migration))); err != nil {
				return err
			}
		case err != nil:
			return err
		case digest != secure.Digest([]byte(migration)):
			return errors.New("existing migration digest differs; do not rewrite applied migrations")
		}
	}
	return tx.Commit(ctx)
}

// runtimeCreates is true when role r may create schemas in this database
// or objects in any schema (see ErrRuntimeCreate).
const runtimeCreates = `(has_database_privilege(r.oid,current_database(),'CREATE') OR EXISTS (SELECT 1 FROM pg_namespace n WHERE has_schema_privilege(r.oid,n.oid,'CREATE')))`

// revokeShadowing takes from every role but the owner the database
// privileges that would let a runtime session put a look-alike in front of
// freightctl's tables: TEMPORARY (see ErrTemporaryTables) and CREATE on the
// database and the public schema (see ErrRuntimeCreate). It then checks the
// runtime role holds none of them anywhere. A database's own privileges are
// not part of a dump, and a new or copied database grants TEMPORARY to every
// role again, so init runs this every time and restore-hold runs it after a
// restore.
func revokeShadowing(ctx context.Context, tx pgx.Tx) error {
	var name string
	if err := tx.QueryRow(ctx, `SELECT current_database()`).Scan(&name); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `REVOKE CREATE, TEMPORARY ON DATABASE `+pgx.Identifier{name}.Sanitize()+` FROM PUBLIC, freightctl_runtime; REVOKE CREATE ON SCHEMA public FROM PUBLIC, freightctl_runtime`); err != nil {
		return err
	}
	var temporary, creates bool
	if err := tx.QueryRow(ctx, `SELECT has_database_privilege(r.oid,current_database(),'TEMPORARY'),`+runtimeCreates+` FROM pg_roles r WHERE rolname='freightctl_runtime'`).Scan(&temporary, &creates); err != nil {
		return err
	}
	if temporary {
		return ErrTemporaryTables
	}
	if creates {
		return ErrRuntimeCreate
	}
	return nil
}

func Provision(ctx context.Context, adminPath, tenant, partner, tokenPath string) error {
	return ProvisionPolicy(ctx, adminPath, tenant, partner, tokenPath, DefaultPermissions, "/")
}

func ProvisionPolicy(ctx context.Context, adminPath, tenant, partner, tokenPath string, permissions []string, root string) error {
	if !ValidID(tenant) || !ValidID(partner) {
		return errors.New("invalid tenant or partner UUID")
	}
	canonical, err := vpath.Canonical(root)
	if err != nil || canonical != root || vpath.ControlPath(root) {
		return vpath.ErrPath
	}
	seen := make(map[string]bool)
	for _, permission := range permissions {
		valid := false
		for _, allowed := range DefaultPermissions {
			if permission == allowed {
				valid = true
			}
		}
		if !valid || seen[permission] {
			return ErrForbidden
		}
		seen[permission] = true
	}
	secret, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		return err
	}
	defer secret.Close()
	if len(secret.Bytes) != 64 {
		return errors.New("token must be 64 bytes")
	}
	p, err := connect(ctx, adminPath)
	if err != nil {
		return err
	}
	defer p.Close()
	tx, err := p.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `SELECT set_config('freightctl.tenant_id',$1,true),set_config('freightctl.partner_id',$2,true)`, tenant, partner)
	if err != nil {
		return err
	}
	actor := secure.NewID()
	if _, err = tx.Exec(ctx, `INSERT INTO tenants VALUES($1) ON CONFLICT DO NOTHING`, tenant); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO partners VALUES($1,$2) ON CONFLICT DO NOTHING`, tenant, partner); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO credentials(tenant_id,partner_id,actor_id,token_hash,permissions,namespace_root) VALUES($1,$2,$3,$4,$5,$6)`, tenant, partner, actor, secure.Digest(secret.Bytes), permissions, root); err != nil {
		return errors.New("cannot enroll duplicate or invalid identity")
	}
	payload, err := json.Marshal(map[string]any{"permissions": permissions, "namespace_root": root, "authority_revision": 1})
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES($1,$2,$3,$4,'ServiceIdentityEnrolled',$4,$5)`, tenant, partner, secure.NewID(), actor, payload); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) Begin(ctx context.Context, scope Scope) (*Transaction, error) {
	return s.begin(ctx, scope, pgx.TxOptions{})
}

func (s *Store) begin(ctx context.Context, scope Scope, options pgx.TxOptions) (*Transaction, error) {
	return s.beginAuthenticated(ctx, scope, options, accountsOpen)
}

// accountsHold is how a transaction holds the partner's accounts from its
// first question on: not at all, together with others who only read them, or
// alone because it may change them or decide something that rests on them.
type accountsHold string

const (
	accountsOpen   accountsHold = ""
	accountsShared accountsHold = `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`
	accountsAlone  accountsHold = `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`
)

func (s *Store) beginAuthenticated(ctx context.Context, scope Scope, options pgx.TxOptions, accounts accountsHold) (*Transaction, error) {
	// PostgreSQL forbids FOR SHARE in a read-only transaction. Authenticate the
	// browser and acquire its ordinary row fence first,then enforce READ ONLY
	// before exposing the transaction to the read service. No domain mutation
	// occurs during authentication;the fence remains held until commit/rollback.
	readOnlyBrowser := options.AccessMode == pgx.ReadOnly && (scope.BrowserSessionID != "" || scope.BrowserSessionHash != "")
	if readOnlyBrowser {
		options.AccessMode = pgx.ReadWrite
	}
	t := &Transaction{Scope: scope}
	signIn, err := t.signIn()
	if err != nil {
		return nil, err
	}
	tx, err := s.openScoped(ctx, scope, options, func(questions *pgx.Batch) {
		// Management serialization must precede browser-session/credential locks.
		// Otherwise two managers can each hold a session needed by the other's
		// invalidation while waiting on the partner's account command lock.
		if accounts != accountsOpen {
			questions.Queue(string(accounts), scope.Tenant+":"+scope.Partner+":accounts")
		}
		questions.Queue(signIn.sql, signIn.arguments...).QueryRow(t.signedIn)
	})
	if err != nil {
		return nil, err
	}
	t.Tx = tx
	ok := false
	defer func() {
		if !ok {
			_ = tx.Rollback(ctx)
		}
	}()
	if err = t.lockBrowserSession(ctx); err != nil {
		return nil, err
	}
	if t.useDue && !scope.SSHKeyOffered {
		s.renewUse(ctx, scope, t.Actor)
	}
	actor := &pgx.Batch{}
	actor.Queue(`SELECT set_config('freightctl.actor_id',$1,true)`, t.Actor)
	actor.Queue(groupsQuery, t.Actor).QueryRow(t.memberOf)
	if scope.Creator != "" {
		actor.Queue(byLinkRule)
	}
	if err = tx.SendBatch(ctx, actor).Close(); err != nil {
		return nil, err
	}
	if err = t.actForOwner(ctx); err != nil {
		return nil, err
	}
	if t.CarriesOut() && t.useDue {
		s.renewUse(ctx, scope, t.Actor)
	}
	if readOnlyBrowser {
		if _, err = tx.Exec(ctx, `SET TRANSACTION READ ONLY`); err != nil {
			return nil, err
		}
	}
	ok = true
	return t, nil
}

// scopedTransaction is shared by ordinary authentication and the opaque browser
// credential lookup. Every domain relation stays locked while its forced RLS
// policy is inspected; no lookup can silently use an owner or bypass role.
func (s *Store) scopedTransaction(ctx context.Context, scope Scope, options pgx.TxOptions) (pgx.Tx, error) {
	return s.openScoped(ctx, scope, options, nil)
}

// openScoped asks everything a transaction must know before its first real
// question in two trips to PostgreSQL instead of one trip per question. Think
// of a guard who takes the whole list of doors along instead of walking back
// after each one. PostgreSQL still answers strictly in order, each question
// after the one before it is done, and the answers are read in that order: a
// check that fails is the last one looked at. further adds questions that
// come after the checks; what they answer is seen only if those passed.
func (s *Store) openScoped(ctx context.Context, scope Scope, options pgx.TxOptions, further func(*pgx.Batch)) (pgx.Tx, error) {
	if !ValidID(scope.Tenant) || !ValidID(scope.Partner) {
		return nil, ErrUnauthorized
	}
	options.BeginQuery = beginLocked(options)
	raw, err := s.Pool.BeginTx(ctx, options)
	if err != nil {
		return nil, err
	}
	var tx pgx.Tx = raw
	if s.fence != nil {
		tx = &replicatedTx{Tx: raw, fence: s.fence}
	}
	ok := false
	defer func() {
		if !ok {
			_ = tx.Rollback(ctx)
		}
	}()
	// A check interrupted by a cancelled request or a lost connection
	// reports that cause; only a check that answered "not isolated" is an
	// isolation failure. Either way nothing is read without the check.
	questions := &pgx.Batch{}
	questions.Queue(`SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relname=ANY($1) AND relrowsecurity AND relforcerowsecurity AND relowner<>(SELECT oid FROM pg_roles WHERE rolname=current_user)`, domainTables).QueryRow(func(row pgx.Row) error {
		var protected int
		if err := row.Scan(&protected); err != nil {
			return err
		}
		if protected != len(domainTables) {
			return ErrIsolation
		}
		return nil
	})
	questions.Queue(writersSafe).QueryRow(func(row pgx.Row) error {
		var safe bool
		if err := row.Scan(&safe); err != nil {
			return err
		}
		if !safe {
			return ErrIsolation
		}
		return nil
	})
	questions.Queue(`SELECT set_config('freightctl.tenant_id',$1,true),set_config('freightctl.partner_id',$2,true),set_config('freightctl.actor_id','',true),set_config('freightctl.browser_session_hash',$3,true),set_config('freightctl.share_secret_hash',$4,true)`, scope.Tenant, scope.Partner, scope.BrowserSessionHash, scope.ShareSecretHash)
	if further != nil {
		further(questions)
	}
	if err = tx.SendBatch(ctx, questions).Close(); err != nil {
		return nil, err
	}
	ok = true
	return tx, nil
}

const writersSafe = `SELECT freightctl_account_writer_safe() AND freightctl_partner_writer_safe() AND freightctl_connection_writer_safe() AND freightctl_guest_writer_safe()`

// beginLocked begins a transaction and holds the relation locks in the same
// trip, before any policy is inspected. ALTER TABLE cannot disable a checked
// policy between that check and the operation's reads or writes.
func beginLocked(options pgx.TxOptions) string {
	begin := "begin"
	if options.IsoLevel != "" {
		begin += " isolation level " + string(options.IsoLevel)
	}
	if options.AccessMode != "" {
		begin += " " + string(options.AccessMode)
	}
	return begin + lockDomainTables
}

var lockDomainTables = func() string {
	names := make([]string, len(domainTables))
	for i, name := range domainTables {
		names[i] = pgx.Identifier{"public", name}.Sanitize()
	}
	return `; LOCK TABLE ` + strings.Join(names, ",") + ` IN ACCESS SHARE MODE`
}()

func (t *Transaction) Replay(ctx context.Context, key, meaning string) (*File, error) {
	// Database ownership serializes concurrent uploads, including different service processes.
	if _, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":"+key); err != nil {
		return nil, err
	}
	var prior, id string
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,file_id::text FROM idempotency WHERE request_key=$1 AND actor_id=$2`, key, t.Actor).Scan(&prior, &id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if prior != meaning {
		return nil, ErrConflict
	}
	return t.File(ctx, id)
}

// AcceptedFile finds the file this account stored under a request key, or
// nil. Unlike Replay it does not compare what the request meant.
func (t *Transaction) AcceptedFile(ctx context.Context, key string) (*File, error) {
	var id string
	err := t.Tx.QueryRow(ctx, `SELECT file_id::text FROM idempotency WHERE request_key=$1 AND actor_id=$2`, key, t.Actor).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return t.File(ctx, id)
}
func (t *Transaction) File(ctx context.Context, id string) (*File, error) {
	f := &File{}
	if err := f.read(t.Tx.QueryRow(ctx, fileQuery, id)); err != nil {
		return nil, err
	}
	return f, nil
}

const fileQuery = `SELECT file_id::text,size_bytes,sha256,policy,accepted_event_id::text FROM files WHERE file_id=$1`

func (f *File) read(row pgx.Row) error {
	err := row.Scan(&f.ID, &f.Size, &f.SHA256, &f.Policy, &f.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
func (t *Transaction) Append(ctx context.Context, kind, resource string, payload any) (string, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	if t.Operator != "" {
		if b, err = operatedBy(b, t.Operator); err != nil {
			return "", err
		}
	}
	if len(b) > 32<<10 || len(kind) < 1 || len(kind) > 128 {
		return "", ErrLimit
	}
	id := secure.NewID()
	_, err = t.Tx.Exec(ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES($1,$2,$3,$4,$5,$6,$7)`, t.Scope.Tenant, t.Scope.Partner, id, t.Actor, kind, resource, b)
	return id, err
}
func (t *Transaction) Accept(ctx context.Context, key, meaning string, f *File) error {
	return t.accept(ctx, key, meaning, f, "", "", nil, nil)
}
func (t *Transaction) AcceptUpload(ctx context.Context, key, meaning string, f *File, uploadID, storageID string) error {
	if !ValidID(uploadID) || !ValidID(storageID) {
		return ErrState
	}
	return t.accept(ctx, key, meaning, f, uploadID, storageID, nil, nil)
}

// inbound is nil, an *AS2InboundBinding, an *AS4InboundBinding, an
// *OFTPInboundBinding or a *PeSITInboundBinding.
func (t *Transaction) accept(ctx context.Context, key, meaning string, f *File, uploadID, storageID string, origin *ExchangeCopyOrigin, inbound any) error {
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	if err := t.Require("write"); err != nil {
		return err
	}
	payload := map[string]any{"schema_version": 2, "size_bytes": f.Size, "sha256": f.SHA256, "policy": f.Policy, "request_key": key, "request_hash": meaning, "protocol_session_id": t.Scope.SessionID, "upload_session_id": uploadID, "storage_id": storageID}
	if origin != nil {
		payload["schema_version"] = 4
		payload["exchange_copy"] = origin
	}
	switch b := inbound.(type) {
	case nil:
	case *AS2InboundBinding:
		payload["as2_receive"] = b
	case *AS4InboundBinding:
		payload["as4_receive"] = b
	case *OFTPInboundBinding:
		payload["oftp_receive"] = b
	case *PeSITInboundBinding:
		payload["pesit_receive"] = b
	default:
		return ErrState
	}
	id, err := t.Append(ctx, "FileAccepted", f.ID, payload)
	if err != nil {
		return err
	}
	f.EventID = id
	_, err = t.Tx.Exec(ctx, `INSERT INTO files VALUES($1,$2,$3,$4,$5,$6,$7)`, t.Scope.Tenant, t.Scope.Partner, f.ID, f.Size, f.SHA256, f.Policy, f.EventID)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO idempotency(tenant_id,partner_id,request_key,request_hash,file_id,actor_id) VALUES($1,$2,$3,$4,$5,$6)`, t.Scope.Tenant, t.Scope.Partner, key, meaning, f.ID, t.Actor)
	if err == nil {
		if t.PendingFiles == nil {
			t.PendingFiles = make(map[string]bool)
		}
		t.PendingFiles[f.ID] = true
	}
	return err
}
func (t *Transaction) Reauthorize(ctx context.Context) error {
	if t.Operator != "" {
		return t.reauthorizeOperator(ctx)
	}
	actor, revision := t.Actor, t.AuthorityRevision
	if err := t.authenticate(ctx); err != nil {
		return err
	}
	if actor != t.Actor || revision != t.AuthorityRevision {
		return ErrUnauthorized
	}
	return nil
}

func (t *Transaction) authenticate(ctx context.Context) error {
	signIn, err := t.signIn()
	if err != nil {
		return err
	}
	if err = t.signedIn(t.Tx.QueryRow(ctx, signIn.sql, signIn.arguments...)); err != nil {
		return err
	}
	return t.lockBrowserSession(ctx)
}

type question struct {
	sql       string
	arguments []any
}

// signIn is the question whether the scope's credential is good right now,
// and signedIn takes its answer.
func (t *Transaction) signIn() (question, error) {
	if t.Scope.TokenHash != "" {
		if t.Scope.Actor != "" || t.Scope.SSHKeyFingerprint != "" {
			return question{}, ErrUnauthorized
		}
		if t.Scope.Creator != "" {
			if t.Scope.AuthorityRevision < 1 || t.Scope.BrowserSessionID != "" || t.Scope.BrowserSessionHash != "" {
				return question{}, ErrUnauthorized
			}
			return question{`SELECT actor_id::text,permissions,namespace_root,authority_revision,expires_at,` + useDueColumn("credentials.") + ` FROM credentials WHERE actor_id=$1 AND tenant_id=$2 AND partner_id=$3 AND freightctl_link_creator_live(tenant_id,partner_id,actor_id,$4,$5) AND freightctl_guest_live(tenant_id,partner_id,actor_id) AND freightctl_account_in_use(tenant_id,partner_id,actor_id)`, []any{t.Scope.Creator, t.Scope.Tenant, t.Scope.Partner, t.Scope.TokenHash, t.Scope.AuthorityRevision}}, nil
		}
		return question{`SELECT actor_id::text,permissions,namespace_root,authority_revision,expires_at,` + useDueColumn("credentials.") + ` FROM credentials WHERE token_hash=$1 AND tenant_id=$2 AND partner_id=$3 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp()) AND freightctl_guest_live(tenant_id,partner_id,actor_id) AND freightctl_account_in_use(tenant_id,partner_id,actor_id)`, []any{t.Scope.TokenHash, t.Scope.Tenant, t.Scope.Partner}}, nil
	}
	if !ValidID(t.Scope.Actor) || t.Scope.SSHKeyFingerprint == "" {
		return question{}, ErrUnauthorized
	}
	return question{`SELECT c.actor_id::text,c.permissions,c.namespace_root,c.authority_revision,c.expires_at,` + useDueColumn("c.") + ` OR coalesce(k.last_used_at<now()-interval '1 hour',true) FROM credentials c JOIN ssh_keys k USING(tenant_id,partner_id,actor_id) WHERE c.actor_id=$1 AND k.fingerprint=$2 AND c.tenant_id=$3 AND c.partner_id=$4 AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()) AND k.revoked_at IS NULL AND freightctl_guest_live(c.tenant_id,c.partner_id,c.actor_id) AND freightctl_account_in_use(c.tenant_id,c.partner_id,c.actor_id)`, []any{t.Scope.Actor, t.Scope.SSHKeyFingerprint, t.Scope.Tenant, t.Scope.Partner}}, nil
}

func (t *Transaction) signedIn(row pgx.Row) error {
	err := row.Scan(&t.Actor, &t.Permissions, &t.Root, &t.AuthorityRevision, &t.ExpiresAt, &t.useDue)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	root, err := vpath.Canonical(t.Root)
	if err != nil || root != t.Root || vpath.ControlPath(root) {
		return ErrIsolation
	}
	if t.Scope.AuthorityRevision > 0 && t.Scope.AuthorityRevision != t.AuthorityRevision {
		return ErrUnauthorized
	}
	return nil
}

func (t *Transaction) lockBrowserSession(ctx context.Context) error {
	if t.Scope.BrowserSessionID != "" || t.Scope.BrowserSessionHash != "" {
		// The parent credential was authenticated above. Row locking obeys
		// UPDATE policies too, so establish this verified actor before locking
		// its browser-session row; the opaque lookup itself remains read-only.
		if _, err := t.Tx.Exec(ctx, `SELECT set_config('freightctl.actor_id',$1,true)`, t.Actor); err != nil {
			return err
		}
		if err := t.currentBrowserSession(ctx); err != nil {
			return err
		}
	}
	return nil
}
func (t *Transaction) Has(permission string) bool {
	for _, p := range t.Permissions {
		if p == permission {
			return true
		}
	}
	return false
}
func (t *Transaction) Require(permission string) error {
	if !t.Has(permission) {
		return ErrForbidden
	}
	return nil
}
func (s *Store) Events(ctx context.Context, scope Scope) ([]Event, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if t.Root != "/" {
		return nil, ErrForbidden
	}
	rows, err := t.Tx.Query(ctx, `SELECT event_id::text,actor_id::text,kind,resource_id::text,payload,happened_at FROM events ORDER BY happened_at DESC,event_id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	result := make([]Event, 0)
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.ID, &e.ActorID, &e.Kind, &e.ResourceID, &e.Payload, &e.At); err != nil {
			rows.Close()
			return nil, err
		}
		result = append(result, redactOnboardingEvent(e))
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}
func Meaning(size int64, digest string) string {
	return secure.Digest([]byte(fmt.Sprintf("integrity-only-v1:%d:%s", size, digest)))
}

// groupsQuery reads the active account groups the actor belongs to. Row
// security shows an account only the groups it is a member of.
const groupsQuery = `SELECT coalesce(array_agg(group_id::text),'{}') FROM account_groups WHERE state='active' AND $1::uuid=ANY(members)`

func (t *Transaction) memberOf(row pgx.Row) error {
	var ids []string
	if err := row.Scan(&ids); err != nil {
		return err
	}
	t.groups = make(map[string]bool, len(ids))
	for _, id := range ids {
		t.groups[id] = true
	}
	return nil
}

// InGroup reports whether the actor is a member of an active account group.
func (t *Transaction) InGroup(group string) bool { return t.groups[group] }
