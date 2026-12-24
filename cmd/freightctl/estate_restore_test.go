package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// A binding fills exactly the fields the export says the destination must
// fill: all of them, nothing else, and never through a recorded value.
func TestBindFieldsFillsOnlyWhatTheExportAsksFor(t *testing.T) {
	template := store.AccountCommand{Operation: "create", Policy: &store.AccountPolicy{Label: "Clerk", Permissions: []string{}}}
	required := []string{"account_id", "policy.namespace_root", "policy.permissions", "--new-token-file"}
	values := func() map[string]json.RawMessage {
		return map[string]json.RawMessage{"account_id": json.RawMessage(`"33333333-3333-4333-8333-333333333333"`),
			"policy.namespace_root": json.RawMessage(`"/clerks"`), "policy.permissions": json.RawMessage(`["list","read"]`),
			"--new-token-file": json.RawMessage(`".private/clerk.token"`)}
	}
	var got store.AccountCommand
	if err := bindFields(template, required, values(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Operation != "create" || got.ID != "33333333-3333-4333-8333-333333333333" || got.Policy.Root != "/clerks" || got.Policy.Label != "Clerk" ||
		!reflect.DeepEqual(got.Policy.Permissions, []string{"list", "read"}) || got.CredentialHash != "" {
		t.Fatalf("bound %+v %+v", got, got.Policy)
	}
	if template.ID != "" || template.Policy.Root != "" {
		t.Fatal("binding changed the template")
	}
	for name, change := range map[string]func(map[string]json.RawMessage){
		"missing":       func(v map[string]json.RawMessage) { delete(v, "policy.permissions") },
		"not a binding": func(v map[string]json.RawMessage) { v["policy.label"] = json.RawMessage(`"Administrator"`) },
		"must name":     func(v map[string]json.RawMessage) { v["--new-token-file"] = json.RawMessage(`42`) },
		"do not fit":    func(v map[string]json.RawMessage) { v["policy.permissions"] = json.RawMessage(`"read"`) },
	} {
		v := values()
		change(v)
		if err := bindFields(template, required, v, &store.AccountCommand{}); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	crossing := []string{"account_id.inner"}
	if err := bindFields(store.AccountCommand{ID: "x"}, crossing, map[string]json.RawMessage{"account_id.inner": json.RawMessage(`1`)}, &store.AccountCommand{}); err == nil ||
		!strings.Contains(err.Error(), "crosses a value") {
		t.Errorf("a binding through a recorded value: %v", err)
	}
}

// A restored connection or output policy stands in only for the exact
// source revision it came from and only for its own kind; anything else
// falls back to the bindings file's references, or stays unbound.
func TestEstateRebinderUsesOnlyExactRestoredRevisions(t *testing.T) {
	ref := func(c byte, v int) workflow.Reference {
		return workflow.Reference{ID: strings.Repeat(string(c), 8) + "-1111-4111-8111-111111111111", Version: v, Hash: strings.Repeat(string(c), 64)}
	}
	connection, output, key, restoredKeySource, intake := ref('a', 2), ref('b', 1), ref('c', 1), ref('e', 3), ref('f', 2)
	restoredConnection, restoredOutput, boundKey, restoredKey, restoredIntake := ref('1', 1), ref('2', 1), ref('3', 1), ref('4', 1), ref('5', 2)
	bind := estateRebinder(map[workflow.Reference]workflow.Reference{connection: restoredConnection}, map[workflow.Reference]workflow.Reference{output: restoredOutput},
		map[workflow.Reference]workflow.Reference{intake: restoredIntake}, map[workflow.Reference]workflow.Reference{restoredKeySource: restoredKey}, map[string]workflow.Reference{key.ID: boundKey})
	for name, c := range map[string]struct {
		kind   string
		source workflow.Reference
		want   workflow.Reference
		ok     bool
	}{
		"restored connection":            {"connection", connection, restoredConnection, true},
		"restored output policy":         {"processing_output_policy", output, restoredOutput, true},
		"bound key":                      {"public_encryption_key", key, boundKey, true},
		"restored key":                   {"public_encryption_key", restoredKeySource, restoredKey, true},
		"another revision of a key":      {"public_encryption_key", ref('e', 2), workflow.Reference{}, false},
		"key as a connection":            {"connection", restoredKeySource, workflow.Reference{}, false},
		"another revision of connection": {"connection", ref('a', 1), workflow.Reference{}, false},
		"output policy as a connection":  {"connection", output, workflow.Reference{}, false},
		"connection as an output policy": {"processing_output_policy", connection, workflow.Reference{}, false},
		"restored intake revision":       {"processing_output_policy", intake, restoredIntake, true},
		"another intake revision":        {"processing_output_policy", ref('f', 1), workflow.Reference{}, false},
		"intake policy as a connection":  {"connection", intake, workflow.Reference{}, false},
		"unknown":                        {"connection", ref('d', 1), workflow.Reference{}, false},
	} {
		if got, ok := bind(c.kind, c.source); ok != c.ok || got != c.want {
			t.Errorf("%s: %+v %v", name, got, ok)
		}
	}
}

// A partner member binds only what its export asks for, and the new
// partner's administrator may get fewer permissions than the source
// registration gave, never one it did not have. A member filed under
// another partner's name, or from another tenant, is not the estate's.
func TestEstatePartnerBindingsNeverWidenTheSourceRegistration(t *testing.T) {
	const tenant, control, sourcePartner = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	registered := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	doc := workflow.PortablePartner{SchemaVersion: 1, Profile: workflow.PortablePartnerProfile, SourceTenant: tenant,
		Source: workflow.Reference{ID: sourcePartner, Version: 1, Hash: strings.Repeat("a", 64)},
		SourceRegistration: &store.Partner{ID: sourcePartner, Label: "Payroll partner", Admin: "44444444-4444-4444-8444-444444444444", AdminLabel: "Payroll administrator",
			Root: "/", Permissions: []string{"read", "write", "list", "admin", "accounts_manage"}, Event: "55555555-5555-4555-8555-555555555555", RegisteredAt: &registered},
		Registration:     store.PartnerCommand{Label: "Payroll partner", AdminLabel: "Payroll administrator"},
		RequiredBindings: []string{"partner_id", "admin_id", "--new-token-file", "permissions", "expected_authority_revision", "expected_tenant_revision"},
	}
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	body := encode(doc)
	manifest := portability.EstateManifest{SourceTenant: tenant, SourcePartner: control}
	member := portability.EstateMember{Name: "partners/" + sourcePartner + ".json", Kind: "partner", Source: encode(doc.Source)}
	values := func() map[string]json.RawMessage {
		return map[string]json.RawMessage{"partner_id": json.RawMessage(`"66666666-6666-4666-8666-666666666666"`), "admin_id": json.RawMessage(`"77777777-7777-4777-8777-777777777777"`),
			"--new-token-file": json.RawMessage(`".private/payroll-admin.token"`), "permissions": json.RawMessage(`["list","read","admin","accounts_manage"]`),
			"expected_authority_revision": json.RawMessage(`1`), "expected_tenant_revision": json.RawMessage(`1`)}
	}
	bindings := func(v map[string]json.RawMessage) *estateBindings {
		return &estateBindings{Members: map[string]map[string]json.RawMessage{member.Name: v}}
	}
	got, err := decodeEstateMember(manifest, member, body, bindings(values()))
	if err != nil {
		t.Fatal(err)
	}
	c := got.partnerCmd
	if got.partner == nil || !got.bound || c.Partner != "66666666-6666-4666-8666-666666666666" || c.Admin != "77777777-7777-4777-8777-777777777777" ||
		c.Label != "Payroll partner" || c.AdminLabel != "Payroll administrator" || c.Credential != "" || c.ExpectedAuthority != 1 || c.ExpectedTenant != 1 ||
		!reflect.DeepEqual(c.Permissions, []string{"list", "read", "admin", "accounts_manage"}) || got.tokenFile != ".private/payroll-admin.token" {
		t.Fatalf("bound %+v token %q", c, got.tokenFile)
	}
	if unbound, err := decodeEstateMember(manifest, member, body, &estateBindings{}); err != nil || unbound.bound || unbound.partner == nil {
		t.Fatalf("an unbound partner member: %+v %v", unbound, err)
	}
	for name, change := range map[string]func(map[string]json.RawMessage){
		"wider than the source": func(v map[string]json.RawMessage) {
			v["permissions"] = json.RawMessage(`["list","read","admin","accounts_manage","workflow_approve"]`)
		},
		"not a binding": func(v map[string]json.RawMessage) {
			v["credential_sha256"] = json.RawMessage(`"` + strings.Repeat("b", 64) + `"`)
		},
		"is missing": func(v map[string]json.RawMessage) { delete(v, "admin_id") },
	} {
		v := values()
		change(v)
		if _, err := decodeEstateMember(manifest, member, body, bindings(v)); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	renamed := member
	renamed.Name = "partners/88888888-8888-4888-8888-888888888888.json"
	if _, err := decodeEstateMember(manifest, renamed, body, &estateBindings{}); !errors.Is(err, portability.ErrEstate) {
		t.Errorf("a partner filed under another partner's name: %v", err)
	}
	other := manifest
	other.SourceTenant = "99999999-9999-4999-8999-999999999999"
	if _, err := decodeEstateMember(other, member, body, &estateBindings{}); !errors.Is(err, portability.ErrEstate) {
		t.Errorf("a partner from another tenant: %v", err)
	}
}

// An AS2 MDN member is kept only when its source names its own delivery
// and what the export checked, takes no bindings, and its body is a
// signed S/MIME message; anything else is refused.
func TestEstateAS2MDNIsKeptOnlyAsASignedMessage(t *testing.T) {
	const delivery = "77777777-7777-4777-8777-777777777777"
	hex := strings.Repeat("ab", 32)
	manifest := portability.EstateManifest{SourceTenant: "11111111-1111-4111-8111-111111111111", SourcePartner: "22222222-2222-4222-8222-222222222222"}
	source := func(change func(*estateMDNSource)) json.RawMessage {
		s := estateMDNSource{Signer: hex, Report: hex, Disposition: "automatic-action/MDN-sent-automatically; processed"}
		s.ID, s.Revision, s.Hash = delivery, 3, hex
		if change != nil {
			change(&s)
		}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	signed := []byte("Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nreport\r\n--b1--\r\n")
	member := portability.EstateMember{Name: "as2-mdns/" + delivery + ".mime", Kind: "as2_mdn", Source: source(nil)}
	got, err := decodeEstateMember(manifest, member, signed, &estateBindings{})
	if err != nil || got.mdn == nil || got.mdn.ID != delivery || got.mdn.Revision != 3 || got.mdn.Signer != hex {
		t.Fatalf("a signed MDN was not kept: %+v %v", got, err)
	}
	opaque := []byte("Content-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\r\n\r\nMIIB\r\n")
	if _, err = decodeEstateMember(manifest, member, opaque, &estateBindings{}); err != nil {
		t.Fatal("an opaque signed MDN was refused", err)
	}
	bound := &estateBindings{Members: map[string]map[string]json.RawMessage{member.Name: {}}}
	if _, err = decodeEstateMember(manifest, member, signed, bound); err == nil || !strings.Contains(err.Error(), "take no bindings") {
		t.Fatal("an MDN took bindings", err)
	}
	refused := map[string]struct {
		member portability.EstateMember
		body   []byte
	}{
		"unsigned body":       {member, []byte("Content-Type: message/disposition-notification\r\n\r\nReporting-UA: x\r\n")},
		"encrypted body":      {member, []byte("Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n\r\nMIIB\r\n")},
		"no MIME headers":     {member, []byte("not a message")},
		"signed, no boundary": {member, []byte("Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"\r\n\r\nx\r\n")},
	}
	for name, change := range map[string]func(*estateMDNSource){
		"another delivery": func(s *estateMDNSource) { s.ID = "77777777-7777-4777-8777-777777777778" },
		"no revision":      func(s *estateMDNSource) { s.Revision = 0 },
		"short signer":     func(s *estateMDNSource) { s.Signer = "ab" },
		"no disposition":   func(s *estateMDNSource) { s.Disposition = "" },
	} {
		m := member
		m.Source = source(change)
		refused[name] = struct {
			member portability.EstateMember
			body   []byte
		}{m, signed}
	}
	extra := member
	extra.Source = json.RawMessage(strings.TrimSuffix(string(source(nil)), "}") + `,"private_key":"x"}`)
	refused["an unknown source field"] = struct {
		member portability.EstateMember
		body   []byte
	}{extra, signed}
	for name, c := range refused {
		if _, err := decodeEstateMember(manifest, c.member, c.body, &estateBindings{}); !errors.Is(err, portability.ErrEstate) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An exchange endpoint member takes exactly one binding, the destination's
// new endpoint ID, which lands in its create command; its participants stay
// the source's account IDs until the restore maps them. A changed profile,
// a name for another endpoint or an extra binding is refused.
func TestEstateExchangeEndpointBindsOnlyItsNewID(t *testing.T) {
	const tenant, partner, endpoint = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	const recipient, sender, bound = "44444444-4444-4444-8444-444444444444", "55555555-5555-4555-8555-555555555555", "66666666-6666-4666-8666-666666666666"
	doc := custody.PortableExchangeEndpoint{SchemaVersion: 1, Profile: custody.PortableExchangeEndpointProfile, SourceTenant: tenant, SourcePartner: partner,
		Source:          store.ExchangeEndpointReference{ID: endpoint, Revision: 2, Hash: strings.Repeat("b", 64)},
		SourceRecipient: recipient, SourceSenders: []string{sender},
		Registration: store.ExchangeEndpointCommand{Operation: "create",
			Definition: &store.ExchangeEndpointDefinition{Schema: 1, Profile: "custody-https-poll-v1", Senders: []store.ExchangeParticipant{}}},
		RequiredBindings: []string{"endpoint_id"},
	}
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	manifest := portability.EstateManifest{SourceTenant: tenant, SourcePartner: partner}
	member := portability.EstateMember{Name: "exchange-endpoints/" + endpoint + ".json", Kind: "exchange_endpoint", Source: encode(doc.Source)}
	bindings := func(v map[string]json.RawMessage) *estateBindings {
		return &estateBindings{Members: map[string]map[string]json.RawMessage{member.Name: v}}
	}
	got, err := decodeEstateMember(manifest, member, encode(doc), bindings(map[string]json.RawMessage{"endpoint_id": json.RawMessage(`"` + bound + `"`)}))
	if err != nil || got.endpoint == nil || !got.bound || got.endpointCmd.ID != bound || got.endpointCmd.Operation != "create" ||
		got.endpointCmd.Definition == nil || got.endpointCmd.Definition.Profile != "custody-https-poll-v1" || got.endpoint.SourceRecipient != recipient {
		t.Fatalf("decoded %+v %v", got, err)
	}
	if unbound, err := decodeEstateMember(manifest, member, encode(doc), &estateBindings{}); err != nil || unbound.bound || unbound.endpoint == nil {
		t.Fatal("an unbound endpoint", err)
	}
	if _, err = decodeEstateMember(manifest, member, encode(doc), bindings(map[string]json.RawMessage{"endpoint_id": json.RawMessage(`"` + bound + `"`),
		"definition.recipient.actor_id": json.RawMessage(`"` + sender + `"`)})); err == nil {
		t.Fatal("a binding beyond the endpoint ID was accepted")
	}
	changed := doc
	changed.Profile = "freightctl-portable-account-v1"
	renamed := member
	renamed.Name = "exchange-endpoints/" + bound + ".json"
	for name, c := range map[string]struct {
		m    portability.EstateMember
		body []byte
	}{"a changed profile": {member, encode(changed)}, "another endpoint's name": {renamed, encode(doc)}} {
		if _, err := decodeEstateMember(manifest, c.m, c.body, &estateBindings{}); !errors.Is(err, portability.ErrEstate) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A retention policy member binds only the destination's current policy
// revision, which lands in the policy change; its minimum and expiry come
// from the source. A policy that saving would refuse, or a name for another
// revision, is refused.
func TestEstateRetentionPolicyBindsOnlyTheExpectedRevision(t *testing.T) {
	const tenant, partner = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	expiry, refused := int64(30*24*3600), int64(7*24*3600)
	doc := custody.PortableRetentionPolicy{SchemaVersion: 1, Profile: custody.PortableRetentionPolicyProfile, SourceTenant: tenant, SourcePartner: partner,
		Source:           custody.RetentionPolicyExportReference{Partner: partner, Revision: 2},
		Registration:     store.RetentionPolicyCommand{MinimumSeconds: 24 * 3600, ExpireAfterSeconds: &expiry, ExpireRefusedAfterSeconds: &refused},
		RequiredBindings: []string{"expected_revision"},
	}
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	manifest := portability.EstateManifest{SourceTenant: tenant, SourcePartner: partner}
	member := portability.EstateMember{Name: "retention-policies/" + partner + "-v2.json", Kind: "retention_policy", Source: encode(doc.Source)}
	bound := &estateBindings{Members: map[string]map[string]json.RawMessage{member.Name: {"expected_revision": json.RawMessage(`5`)}}}
	got, err := decodeEstateMember(manifest, member, encode(doc), bound)
	if err != nil || got.retention == nil || !got.bound || got.retentionCmd.ExpectedRevision != 5 || got.retentionCmd.MinimumSeconds != 24*3600 ||
		got.retentionCmd.ExpireAfterSeconds == nil || *got.retentionCmd.ExpireAfterSeconds != expiry ||
		got.retentionCmd.ExpireRefusedAfterSeconds == nil || *got.retentionCmd.ExpireRefusedAfterSeconds != refused {
		t.Fatalf("decoded %+v %v", got, err)
	}
	if _, err = decodeEstateMember(manifest, member, encode(doc), &estateBindings{Members: map[string]map[string]json.RawMessage{member.Name: {
		"expected_revision": json.RawMessage(`5`), "minimum_seconds": json.RawMessage(`0`)}}}); err == nil {
		t.Fatal("a binding that lowers the minimum was accepted")
	}
	short := int64(60)
	invalid := doc
	invalid.Registration = store.RetentionPolicyCommand{MinimumSeconds: 0, ExpireAfterSeconds: &short}
	other := member
	other.Name = "retention-policies/" + partner + "-v3.json"
	for name, c := range map[string]struct {
		m    portability.EstateMember
		body []byte
	}{"an expiry under an hour": {member, encode(invalid)}, "another revision's name": {other, encode(doc)}} {
		if _, err := decodeEstateMember(manifest, c.m, c.body, &estateBindings{}); !errors.Is(err, portability.ErrEstate) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A partner's storage limit binds only the revision of the limit it replaces
// in the destination; its numbers come from the source. Numbers that saving
// would refuse, a limit that limits nothing, and a file named for another
// partner or revision are refused.
func TestEstatePartnerStorageLimitBindsOnlyTheExpectedRevision(t *testing.T) {
	const tenant, partner, limited = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	most, files, none := int64(5_000_000_000), int64(1000), int64(0)
	doc := custody.PortablePartnerStorageLimit{SchemaVersion: 1, Profile: custody.PortablePartnerStorageLimitProfile, SourceTenant: tenant, SourcePartner: partner,
		Source:           custody.PartnerStorageLimitExportReference{Partner: limited, Revision: 2},
		Registration:     store.PartnerStorageCommand{MaxBytes: &most, MaxObjects: &files},
		RequiredBindings: []string{"expected_revision"},
	}
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	manifest := portability.EstateManifest{SourceTenant: tenant, SourcePartner: partner}
	member := portability.EstateMember{Name: "partner-storage-limits/" + limited + "-v2.json", Kind: "partner_storage_limit", Source: encode(doc.Source)}
	bind := func(values map[string]json.RawMessage) *estateBindings {
		return &estateBindings{Members: map[string]map[string]json.RawMessage{member.Name: values}}
	}
	got, err := decodeEstateMember(manifest, member, encode(doc), bind(map[string]json.RawMessage{"expected_revision": json.RawMessage(`3`)}))
	if err != nil || got.limit == nil || !got.bound || got.limitCmd.ExpectedRevision != 3 || got.limitCmd.MaxBytes == nil || *got.limitCmd.MaxBytes != most ||
		got.limitCmd.MaxObjects == nil || *got.limitCmd.MaxObjects != files {
		t.Fatalf("decoded %+v %v", got, err)
	}
	for name, values := range map[string]map[string]json.RawMessage{
		"a higher number":             {"expected_revision": json.RawMessage(`3`), "max_bytes": json.RawMessage(`9000000000`)},
		"no revision":                 {},
		"a revision below 0":          {"expected_revision": json.RawMessage(`-1`)},
		"a partner of its own choice": {"expected_revision": json.RawMessage(`3`), "partner_id": json.RawMessage(`"` + partner + `"`)},
	} {
		if _, err := decodeEstateMember(manifest, member, encode(doc), bind(values)); err == nil {
			t.Errorf("a binding with %s was accepted", name)
		}
	}
	// The rule for every partner names no partner and is filed as a rule: a
	// limit cannot pass for it, nor it for a limit.
	rule, ruleMember := doc, member
	rule.Profile, rule.Source.Partner = custody.PortablePartnerStorageRuleProfile, ""
	ruleMember.Name, ruleMember.Kind, ruleMember.Source = "partner-storage-rules/"+tenant+"-v2.json", "partner_storage_rule", encode(rule.Source)
	bound := &estateBindings{Members: map[string]map[string]json.RawMessage{ruleMember.Name: {"expected_revision": json.RawMessage(`3`)}}}
	if got, err := decodeEstateMember(manifest, ruleMember, encode(rule), bound); err != nil || got.limit.Source.Partner != "" || !got.bound || got.limitCmd.ExpectedRevision != 3 {
		t.Fatalf("decoded %+v %v", got, err)
	}
	named, disguised, stray := rule, doc, ruleMember
	named.Source.Partner = limited
	disguised.Source.Partner = ""
	stray.Name = "partner-storage-rules/" + partner + "-v2.json"
	asRule := func(d custody.PortablePartnerStorageLimit) portability.EstateMember {
		m := ruleMember
		m.Source = encode(d.Source)
		return m
	}
	for name, c := range map[string]struct {
		m    portability.EstateMember
		body []byte
	}{"a rule for one partner": {asRule(named), encode(named)}, "a limit filed as a rule": {asRule(doc), encode(doc)}, "a limit without a partner": {asRule(disguised), encode(disguised)},
		"a rule filed under another ID": {stray, encode(rule)}} {
		if _, err := decodeEstateMember(manifest, c.m, c.body, &estateBindings{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	nothing, zero, elsewhere := doc, doc, doc
	nothing.Registration = store.PartnerStorageCommand{}
	zero.Registration = store.PartnerStorageCommand{MaxBytes: &none}
	elsewhere.SourceTenant = partner
	otherRevision, otherPartner := member, member
	otherRevision.Name = "partner-storage-limits/" + limited + "-v3.json"
	otherPartner.Name = "partner-storage-limits/" + partner + "-v2.json"
	for name, c := range map[string]struct {
		m    portability.EstateMember
		body []byte
	}{"a limit of nothing": {member, encode(nothing)}, "room for 0 bytes": {member, encode(zero)}, "another tenant's limit": {member, encode(elsewhere)},
		"another revision's name": {otherRevision, encode(doc)}, "another partner's name": {otherPartner, encode(doc)}} {
		if _, err := decodeEstateMember(manifest, c.m, c.body, &estateBindings{}); !errors.Is(err, portability.ErrEstate) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
