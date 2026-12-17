package store

import "testing"

func TestDispatchReviewSchemaCannotAcquireAnotherProtocolCapability(t *testing.T) {
	profiles := map[int]OutboundDispatchEffect{1: {Protocol: "sftp"}, 2: {Protocol: "ftps", FTPS: &OutboundFTPSEffect{}}, 3: {Protocol: "webdav", DAV: &OutboundDAVEffect{}}, 4: {Protocol: "as2", AS2: &OutboundAS2Effect{}}, 5: {Protocol: "nats-jetstream", JetStream: &OutboundJetStreamEffect{}}, 6: {Protocol: "as1-smtps", AS1: &OutboundAS1Effect{}}, 7: {Protocol: "as3-ftps", AS3: &OutboundAS3Effect{}}, 8: {Protocol: "s3", S3: &OutboundS3Effect{}}, 9: {Protocol: "azure-blob", AzureBlob: &OutboundAzureBlobEffect{}}, 10: {Protocol: "gcs", GCS: &OutboundGCSEffect{}}, 11: {Protocol: "smb", SMB: &OutboundSMBEffect{}}, 12: {Protocol: "as4", AS4: &OutboundAS4Effect{}}, 13: {Protocol: "oftp2", OFTP2: &OutboundOFTP2Effect{}}, 14: {Protocol: "pesit", PeSIT: &OutboundPeSITEffect{}}, 15: {Protocol: "msgraph-drive", GraphDrive: &OutboundGraphDriveEffect{}}}
	for want, profile := range profiles {
		for schema := 1; schema <= 15; schema++ {
			if validOutboundDispatchProtocol(schema, profile) != (schema == want) {
				t.Fatal("dispatch review schema and protocol capability diverged")
			}
		}
	}
	for _, bad := range []OutboundDispatchEffect{{Protocol: "webdav"}, {Protocol: "webdav", DAV: &OutboundDAVEffect{}, FTPS: &OutboundFTPSEffect{}}, {Protocol: "webdav", DAV: &OutboundDAVEffect{}, Workflow: &ExecutionBinding{}}, {Protocol: "webdav", DAV: &OutboundDAVEffect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "sftp", DAV: &OutboundDAVEffect{}}, {Protocol: "unknown"},
		{Protocol: "nats-jetstream"}, {Protocol: "nats-jetstream", JetStream: &OutboundJetStreamEffect{}, DAV: &OutboundDAVEffect{}}, {Protocol: "nats-jetstream", JetStream: &OutboundJetStreamEffect{}, Workflow: &ExecutionBinding{}},
		{Protocol: "nats-jetstream", JetStream: &OutboundJetStreamEffect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "sftp", JetStream: &OutboundJetStreamEffect{}}, {Protocol: "webdav", DAV: &OutboundDAVEffect{}, JetStream: &OutboundJetStreamEffect{}},
		{Protocol: "as1-smtps"}, {Protocol: "as1-smtps", AS1: &OutboundAS1Effect{}, AS2: &OutboundAS2Effect{}}, {Protocol: "as1-smtps", AS1: &OutboundAS1Effect{}, JetStream: &OutboundJetStreamEffect{}},
		{Protocol: "as1-smtps", AS1: &OutboundAS1Effect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "as1-smtps", AS1: &OutboundAS1Effect{}, Workflow: &ExecutionBinding{}}, {Protocol: "as2", AS2: &OutboundAS2Effect{}, AS1: &OutboundAS1Effect{}},
		{Protocol: "as3-ftps"}, {Protocol: "as3-ftps", AS3: &OutboundAS3Effect{}, AS1: &OutboundAS1Effect{}}, {Protocol: "as3-ftps", AS3: &OutboundAS3Effect{}, FTPS: &OutboundFTPSEffect{}},
		{Protocol: "as3-ftps", AS3: &OutboundAS3Effect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "as3-ftps", AS3: &OutboundAS3Effect{}, Workflow: &ExecutionBinding{}}, {Protocol: "ftps", FTPS: &OutboundFTPSEffect{}, AS3: &OutboundAS3Effect{}},
		{Protocol: "as1-smtps", AS1: &OutboundAS1Effect{}, AS3: &OutboundAS3Effect{}},
		{Protocol: "s3"}, {Protocol: "s3", S3: &OutboundS3Effect{}, DAV: &OutboundDAVEffect{}}, {Protocol: "s3", S3: &OutboundS3Effect{}, AS3: &OutboundAS3Effect{}},
		{Protocol: "s3", S3: &OutboundS3Effect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "s3", S3: &OutboundS3Effect{}, Workflow: &ExecutionBinding{}}, {Protocol: "webdav", DAV: &OutboundDAVEffect{}, S3: &OutboundS3Effect{}},
		{Protocol: "sftp", S3: &OutboundS3Effect{}},
		{Protocol: "azure-blob"}, {Protocol: "azure-blob", AzureBlob: &OutboundAzureBlobEffect{}, S3: &OutboundS3Effect{}}, {Protocol: "s3", S3: &OutboundS3Effect{}, AzureBlob: &OutboundAzureBlobEffect{}},
		{Protocol: "azure-blob", AzureBlob: &OutboundAzureBlobEffect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "azure-blob", AzureBlob: &OutboundAzureBlobEffect{}, Workflow: &ExecutionBinding{}}, {Protocol: "sftp", AzureBlob: &OutboundAzureBlobEffect{}},
		{Protocol: "gcs"}, {Protocol: "gcs", GCS: &OutboundGCSEffect{}, AzureBlob: &OutboundAzureBlobEffect{}}, {Protocol: "azure-blob", AzureBlob: &OutboundAzureBlobEffect{}, GCS: &OutboundGCSEffect{}},
		{Protocol: "gcs", GCS: &OutboundGCSEffect{}, S3: &OutboundS3Effect{}}, {Protocol: "gcs", GCS: &OutboundGCSEffect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "gcs", GCS: &OutboundGCSEffect{}, Workflow: &ExecutionBinding{}},
		{Protocol: "sftp", GCS: &OutboundGCSEffect{}}, {Protocol: "s3", S3: &OutboundS3Effect{}, GCS: &OutboundGCSEffect{}},
		{Protocol: "smb"}, {Protocol: "smb", SMB: &OutboundSMBEffect{}, GCS: &OutboundGCSEffect{}}, {Protocol: "gcs", GCS: &OutboundGCSEffect{}, SMB: &OutboundSMBEffect{}},
		{Protocol: "smb", SMB: &OutboundSMBEffect{}, FTPS: &OutboundFTPSEffect{}}, {Protocol: "smb", SMB: &OutboundSMBEffect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "smb", SMB: &OutboundSMBEffect{}, Workflow: &ExecutionBinding{}},
		{Protocol: "sftp", SMB: &OutboundSMBEffect{}}, {Protocol: "ftps", FTPS: &OutboundFTPSEffect{}, SMB: &OutboundSMBEffect{}},
		{Protocol: "as4"}, {Protocol: "as4", AS4: &OutboundAS4Effect{}, AS2: &OutboundAS2Effect{}}, {Protocol: "as2", AS2: &OutboundAS2Effect{}, AS4: &OutboundAS4Effect{}},
		{Protocol: "as4", AS4: &OutboundAS4Effect{}, SMB: &OutboundSMBEffect{}}, {Protocol: "smb", SMB: &OutboundSMBEffect{}, AS4: &OutboundAS4Effect{}}, {Protocol: "as4", AS4: &OutboundAS4Effect{}, Encryption: &EncryptionPolicy{}},
		{Protocol: "as4", AS4: &OutboundAS4Effect{}, Workflow: &ExecutionBinding{}}, {Protocol: "sftp", AS4: &OutboundAS4Effect{}}, {Protocol: "smb", AS4: &OutboundAS4Effect{}},
		{Protocol: "oftp2"}, {Protocol: "oftp2", OFTP2: &OutboundOFTP2Effect{}, AS4: &OutboundAS4Effect{}}, {Protocol: "as4", AS4: &OutboundAS4Effect{}, OFTP2: &OutboundOFTP2Effect{}},
		{Protocol: "oftp2", OFTP2: &OutboundOFTP2Effect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "oftp2", OFTP2: &OutboundOFTP2Effect{}, Workflow: &ExecutionBinding{}}, {Protocol: "sftp", OFTP2: &OutboundOFTP2Effect{}},
		{Protocol: "pesit"}, {Protocol: "pesit", PeSIT: &OutboundPeSITEffect{}, OFTP2: &OutboundOFTP2Effect{}}, {Protocol: "oftp2", OFTP2: &OutboundOFTP2Effect{}, PeSIT: &OutboundPeSITEffect{}},
		{Protocol: "pesit", PeSIT: &OutboundPeSITEffect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "pesit", PeSIT: &OutboundPeSITEffect{}, Workflow: &ExecutionBinding{}}, {Protocol: "sftp", PeSIT: &OutboundPeSITEffect{}},
		{Protocol: "msgraph-drive"}, {Protocol: "msgraph-drive", GraphDrive: &OutboundGraphDriveEffect{}, PeSIT: &OutboundPeSITEffect{}}, {Protocol: "pesit", PeSIT: &OutboundPeSITEffect{}, GraphDrive: &OutboundGraphDriveEffect{}},
		{Protocol: "msgraph-drive", GraphDrive: &OutboundGraphDriveEffect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "msgraph-drive", GraphDrive: &OutboundGraphDriveEffect{}, Workflow: &ExecutionBinding{}}, {Protocol: "sftp", GraphDrive: &OutboundGraphDriveEffect{}}} {
		for schema := 1; schema <= 15; schema++ {
			if validOutboundDispatchProtocol(schema, bad) {
				t.Fatal("mixed or unknown capability acquired dispatch authority")
			}
		}
	}
}
