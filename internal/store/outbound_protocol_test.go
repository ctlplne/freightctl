package store

import "testing"

func TestDispatchReviewSchemaCannotAcquireAnotherProtocolCapability(t *testing.T) {
	profiles := map[int]OutboundDispatchEffect{1: {Protocol: "sftp"}, 2: {Protocol: "ftps", FTPS: &OutboundFTPSEffect{}}, 3: {Protocol: "webdav", DAV: &OutboundDAVEffect{}}, 4: {Protocol: "as2", AS2: &OutboundAS2Effect{}}, 5: {Protocol: "nats-jetstream", JetStream: &OutboundJetStreamEffect{}}}
	for want, profile := range profiles {
		for schema := 1; schema <= 5; schema++ {
			if validOutboundDispatchProtocol(schema, profile) != (schema == want) {
				t.Fatal("dispatch review schema and protocol capability diverged")
			}
		}
	}
	for _, bad := range []OutboundDispatchEffect{{Protocol: "webdav"}, {Protocol: "webdav", DAV: &OutboundDAVEffect{}, FTPS: &OutboundFTPSEffect{}}, {Protocol: "webdav", DAV: &OutboundDAVEffect{}, Workflow: &ExecutionBinding{}}, {Protocol: "webdav", DAV: &OutboundDAVEffect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "sftp", DAV: &OutboundDAVEffect{}}, {Protocol: "unknown"},
		{Protocol: "nats-jetstream"}, {Protocol: "nats-jetstream", JetStream: &OutboundJetStreamEffect{}, DAV: &OutboundDAVEffect{}}, {Protocol: "nats-jetstream", JetStream: &OutboundJetStreamEffect{}, Workflow: &ExecutionBinding{}},
		{Protocol: "nats-jetstream", JetStream: &OutboundJetStreamEffect{}, Encryption: &EncryptionPolicy{}}, {Protocol: "sftp", JetStream: &OutboundJetStreamEffect{}}, {Protocol: "webdav", DAV: &OutboundDAVEffect{}, JetStream: &OutboundJetStreamEffect{}}} {
		for schema := 1; schema <= 5; schema++ {
			if validOutboundDispatchProtocol(schema, bad) {
				t.Fatal("mixed or unknown capability acquired dispatch authority")
			}
		}
	}
}
