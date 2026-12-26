"""Explicit fresh-CI and retained metadata profiles; no database lifecycle."""
import hashlib

CURRENT_PROFILE = {"schema": 216, "metadata_tables": 163, "forced_rls_tables": 162}
SSH_KEYS_215_PROFILE = {"schema": 215, "metadata_tables": 162, "forced_rls_tables": 161}
EVERYBODYS_CALENDARS_214_PROFILE = {"schema": 214, "metadata_tables": 162, "forced_rls_tables": 161}
PATIENT_COLLECTIONS_213_PROFILE = {"schema": 213, "metadata_tables": 162, "forced_rls_tables": 161}
OPERATORS_212_PROFILE = {"schema": 212, "metadata_tables": 162, "forced_rls_tables": 161}
WORKFLOW_RECEIVERS_211_PROFILE = {"schema": 211, "metadata_tables": 162, "forced_rls_tables": 161}
NAMED_SERVERS_210_PROFILE = {"schema": 210, "metadata_tables": 162, "forced_rls_tables": 161}
LONG_ATTEMPTS_209_PROFILE = {"schema": 209, "metadata_tables": 162, "forced_rls_tables": 161}
PATIENT_DELIVERIES_208_PROFILE = {"schema": 208, "metadata_tables": 162, "forced_rls_tables": 161}
NETWORK_RULES_207_PROFILE = {"schema": 207, "metadata_tables": 162, "forced_rls_tables": 161}
LINK_GRACE_206_PROFILE = {"schema": 206, "metadata_tables": 161, "forced_rls_tables": 160}
PARTNER_RULES_205_PROFILE = {"schema": 205, "metadata_tables": 160, "forced_rls_tables": 159}
ATTENTION_STORAGE_204_PROFILE = {"schema": 204, "metadata_tables": 159, "forced_rls_tables": 158}
PARTNER_LIMITS_203_PROFILE = {"schema": 203, "metadata_tables": 159, "forced_rls_tables": 158}
TENANT_LIMITS_202_PROFILE = {"schema": 202, "metadata_tables": 158, "forced_rls_tables": 157}
REFUSED_FILES_201_PROFILE = {"schema": 201, "metadata_tables": 157, "forced_rls_tables": 156}
FILES_IN_USE_200_PROFILE = {"schema": 200, "metadata_tables": 157, "forced_rls_tables": 156}
WINDOWS_REFERENCES_199_PROFILE = {"schema": 199, "metadata_tables": 157, "forced_rls_tables": 156}
NAMESPACE_SIZES_198_PROFILE = {"schema": 198, "metadata_tables": 157, "forced_rls_tables": 156}
RETENTION_CHECKS_197_PROFILE = {"schema": 197, "metadata_tables": 156, "forced_rls_tables": 155}
UPLOAD_EXPIRY_192_PROFILE = {"schema": 192, "metadata_tables": 156, "forced_rls_tables": 155}
UPLOAD_RECLAIM_191_PROFILE = {"schema": 191, "metadata_tables": 156, "forced_rls_tables": 155}
PACKAGE_RESUME_190_PROFILE = {"schema": 190, "metadata_tables": 155, "forced_rls_tables": 154}
RETENTION_87_PROFILE = {"schema": 87, "metadata_tables": 90, "forced_rls_tables": 89}
REPORT_RESULT_PROFILE = {"schema": 86, "metadata_tables": 86, "forced_rls_tables": 85}
REPORT_DUE_PROFILE = {"schema": 85, "metadata_tables": 85, "forced_rls_tables": 84}
REPORT_SCHEDULE_PROFILE = {"schema": 84, "metadata_tables": 85, "forced_rls_tables": 84}
SAVED_REPORT_PROFILE = {"schema": 83, "metadata_tables": 84, "forced_rls_tables": 83}
AS2_NEGATIVE_MDN_PROFILE = {"schema": 82, "metadata_tables": 83, "forced_rls_tables": 82}
AS2_REJECTED_CALLBACK_PROFILE = {"schema": 78, "metadata_tables": 83, "forced_rls_tables": 82}
AS2_RECEIPT_CAPTURE_PROFILE = {"schema": 71, "metadata_tables": 81, "forced_rls_tables": 80}
AS2_DELIVERY_PROFILE = {"schema": 70, "metadata_tables": 80, "forced_rls_tables": 79}
AS2_PREPARED_PROFILE = {"schema": 69, "metadata_tables": 80, "forced_rls_tables": 79}
INTEGRITY_REPORT_PROFILE = {"schema": 68, "metadata_tables": 79, "forced_rls_tables": 78}
OPERATOR_CONNECTION_PROFILE = {"schema": 67, "metadata_tables": 78, "forced_rls_tables": 77}
DAV_DELIVERY_PROFILE = {"schema": 66, "metadata_tables": 78, "forced_rls_tables": 77}
DAV_BASIC_SOURCE_PROFILE = {"schema": 65, "metadata_tables": 78, "forced_rls_tables": 77}
DAV_COLLECTION_PROFILE = {"schema": 64, "metadata_tables": 78, "forced_rls_tables": 77}
NAMESPACE_PROPERTIES_PROFILE = {"schema": 63, "metadata_tables": 78, "forced_rls_tables": 77}
LOCAL_CALENDAR_PROFILE = {"schema": 62, "metadata_tables": 78, "forced_rls_tables": 77}
LOCAL_COLLECTION_PROFILE = {"schema": 61, "metadata_tables": 78, "forced_rls_tables": 77}
AUTHORITY_FENCE_PROFILE = {"schema": 60, "metadata_tables": 78, "forced_rls_tables": 77}
PROCESSING_PROPOSAL_PROFILE = {"schema": 59, "metadata_tables": 78, "forced_rls_tables": 77}
PROCESSING_SCHEDULE_PROFILE = {"schema": 58, "metadata_tables": 77, "forced_rls_tables": 76}
COMPOSED_PROCESSING_PROFILE = {"schema": 57, "metadata_tables": 77, "forced_rls_tables": 76}
PRODUCER_OUTPUT_PROFILE = {"schema": 56, "metadata_tables": 77, "forced_rls_tables": 76}
OUTPUT_REGISTRY_PROFILE = {"schema": 55, "metadata_tables": 76, "forced_rls_tables": 75}
PROCESSING_REVIEW_PROFILE = {"schema": 54, "metadata_tables": 75, "forced_rls_tables": 74}
PROCESSING_PROFILE = {"schema": 53, "metadata_tables": 74, "forced_rls_tables": 73}
SCOPED_PROJECTION_PROFILE = {"schema": 52, "metadata_tables": 73, "forced_rls_tables": 72}
PROJECTION_PROFILE = {"schema": 51, "metadata_tables": 73, "forced_rls_tables": 72}
XLSX_RECORDS_PROFILE = {"schema": 50, "metadata_tables": 71, "forced_rls_tables": 70}
XML_RECORDS_PROFILE = {"schema": 49, "metadata_tables": 71, "forced_rls_tables": 70}
FIXED_WIDTH_PROFILE = {"schema": 48, "metadata_tables": 71, "forced_rls_tables": 70}
JSON_RECORDS_PROFILE = {"schema": 47, "metadata_tables": 71, "forced_rls_tables": 70}
AUDIT_PROFILE = {"schema": 46, "metadata_tables": 71, "forced_rls_tables": 70}
COPY_PROFILE = {"schema": 45, "metadata_tables": 71, "forced_rls_tables": 70}
HISTORY_PROFILE = {"schema": 44, "metadata_tables": 71, "forced_rls_tables": 70}
CLOSURE_PROFILE = {"schema": 43, "metadata_tables": 71, "forced_rls_tables": 70}
RECEIVE_VIEW_PROFILE = {"schema": 42, "metadata_tables": 69, "forced_rls_tables": 68}
PREVIOUS_PROFILE = {"schema": 41, "metadata_tables": 67, "forced_rls_tables": 66}
COLLECTION_FTPS_PROFILE = {"schema": 40, "metadata_tables": 64, "forced_rls_tables": 63}
ENCRYPTION_FTPS_PROFILE = {"schema": 39, "metadata_tables": 64, "forced_rls_tables": 63}
PROGRAM_FTPS_PROFILE = {"schema": 38, "metadata_tables": 64, "forced_rls_tables": 63}
LEGACY_PROFILE = {"schema": 37, "metadata_tables": 64, "forced_rls_tables": 63}
DIRECT_FTPS_PROFILE = {"schema": 36, "metadata_tables": 64, "forced_rls_tables": 63}
RETAINED_PROFILE = {"schema": 35, "metadata_tables": 64, "forced_rls_tables": 63}


def profile(version):
    if type(version) is not int:
        raise ValueError("metadata schema profile differs")
    for value in (CURRENT_PROFILE, SSH_KEYS_215_PROFILE, EVERYBODYS_CALENDARS_214_PROFILE, PATIENT_COLLECTIONS_213_PROFILE, OPERATORS_212_PROFILE, WORKFLOW_RECEIVERS_211_PROFILE, NAMED_SERVERS_210_PROFILE, LONG_ATTEMPTS_209_PROFILE, PATIENT_DELIVERIES_208_PROFILE, NETWORK_RULES_207_PROFILE, LINK_GRACE_206_PROFILE, PARTNER_RULES_205_PROFILE, ATTENTION_STORAGE_204_PROFILE, PARTNER_LIMITS_203_PROFILE, TENANT_LIMITS_202_PROFILE, REFUSED_FILES_201_PROFILE, FILES_IN_USE_200_PROFILE, WINDOWS_REFERENCES_199_PROFILE, NAMESPACE_SIZES_198_PROFILE, RETENTION_CHECKS_197_PROFILE, UPLOAD_EXPIRY_192_PROFILE, UPLOAD_RECLAIM_191_PROFILE, PACKAGE_RESUME_190_PROFILE, RETENTION_87_PROFILE, REPORT_RESULT_PROFILE, REPORT_DUE_PROFILE, REPORT_SCHEDULE_PROFILE, SAVED_REPORT_PROFILE, AS2_NEGATIVE_MDN_PROFILE, AS2_REJECTED_CALLBACK_PROFILE, AS2_RECEIPT_CAPTURE_PROFILE, AS2_DELIVERY_PROFILE, AS2_PREPARED_PROFILE, INTEGRITY_REPORT_PROFILE, OPERATOR_CONNECTION_PROFILE, DAV_DELIVERY_PROFILE, DAV_BASIC_SOURCE_PROFILE, DAV_COLLECTION_PROFILE, NAMESPACE_PROPERTIES_PROFILE, LOCAL_CALENDAR_PROFILE, LOCAL_COLLECTION_PROFILE, AUTHORITY_FENCE_PROFILE, PROCESSING_PROPOSAL_PROFILE, PROCESSING_SCHEDULE_PROFILE, COMPOSED_PROCESSING_PROFILE, PRODUCER_OUTPUT_PROFILE, OUTPUT_REGISTRY_PROFILE, PROCESSING_REVIEW_PROFILE, PROCESSING_PROFILE, SCOPED_PROJECTION_PROFILE, PROJECTION_PROFILE, XLSX_RECORDS_PROFILE, XML_RECORDS_PROFILE, FIXED_WIDTH_PROFILE, JSON_RECORDS_PROFILE, AUDIT_PROFILE, COPY_PROFILE, HISTORY_PROFILE, CLOSURE_PROFILE, RECEIVE_VIEW_PROFILE, PREVIOUS_PROFILE, COLLECTION_FTPS_PROFILE, ENCRYPTION_FTPS_PROFILE, PROGRAM_FTPS_PROFILE, LEGACY_PROFILE, DIRECT_FTPS_PROFILE, RETAINED_PROFILE):
        if version == value["schema"]:
            return value
    raise ValueError("metadata schema profile differs")


def migration_ledger(root, version):
    profile(version)
    source = root / "internal/store"
    files = [source / "schema.sql"] + sorted(source.glob("[0-9][0-9][0-9]_*.sql"))
    if len(files) != CURRENT_PROFILE["schema"] or any(p.is_symlink() or not p.is_file() for p in files):
        raise ValueError("metadata migration source profile differs")
    return [{"version": i + 1, "digest": hashlib.sha256(p.read_bytes()).hexdigest()}
            for i, p in enumerate(files[:version])]


def require_snapshot(root, snapshot, version):
    expected = profile(version)
    if (not isinstance(snapshot, dict) or snapshot.get("runtime_role_safe") is not True
            or snapshot.get("migration_ledger") != migration_ledger(root, version)
            or type(snapshot.get("forced_rls_tables")) is not int
            or snapshot["forced_rls_tables"] != expected["forced_rls_tables"]
            or not isinstance(snapshot.get("tables"), list)
            or len(snapshot["tables"]) != expected["metadata_tables"]):
        raise ValueError("metadata schema/security profile differs")
