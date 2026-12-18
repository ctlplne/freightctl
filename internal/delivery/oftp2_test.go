package delivery

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/oftp"
	"github.com/ctlplne/freightctl/internal/store"
)

func oftp2Request() *OFTP2Request {
	return &OFTP2Request{
		Destination: secure.OFTPDestination{Address: "127.0.0.1:6619", ServerName: "oftp.partner.test", CAFile: "/private/oftp-partner-ca.pem", CASHA256: strings.Repeat("a", 64)},
		StationCode: "O0013FREIGHTCTL", StationPassword: "/private/oftp-station.password", PartnerCode: "O0013PARTNER",
		EERPCertificate: "/private/oftp-partner-eerp.der", EERPPin: strings.Repeat("b", 64),
		Dataset: "ORDERS.CSV", Description: "December orders", CipherSuite: secure.OFTPSuiteAESSHA256,
		ReceiverContract: store.OFTP2ReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("c", 64), Response: "signed-eerp", Duplicates: "virtual-file-identity", Payload: "unstructured-exact-octets"},
	}
}

func oftp2Spec(t *testing.T, source store.File) *Definition {
	t.Helper()
	spec := &Definition{Schema: 13, Filename: "orders.csv", Source: source, OFTP2: &OFTP2Definition{OFTP2Request: *oftp2Request()}}
	mintOFTP2Identity(spec, time.Date(2026, 12, 4, 15, 30, 45, 0, time.UTC))
	return spec
}

func TestOFTP2RequestIsExactAndCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	if _, _, err := requestDestination(Request{Filename: "orders.csv", OFTP2: oftp2Request()}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"directory":           func(r *Request) { r.Directory = "/inbox" },
		"ssh":                 func(r *Request) { r.Address = "127.0.0.1:22" },
		"as4":                 func(r *Request) { r.AS4 = as4Request() },
		"smb":                 func(r *Request) { r.SMB = smbContract() },
		"as2":                 func(r *Request) { r.AS2 = &AS2Selection{} },
		"filename":            func(r *Request) { r.Filename = "../x" },
		"host address":        func(r *Request) { r.OFTP2.Destination.Address = "oftp.partner.test:6619" },
		"unpinned CA":         func(r *Request) { r.OFTP2.Destination.CASHA256 = "" },
		"relative password":   func(r *Request) { r.OFTP2.StationPassword = "station.password" },
		"password is CA":      func(r *Request) { r.OFTP2.StationPassword = r.OFTP2.Destination.CAFile },
		"password is EERP":    func(r *Request) { o := r.OFTP2; o.StationPassword = o.EERPCertificate },
		"EERP is CA":          func(r *Request) { r.OFTP2.EERPCertificate = r.OFTP2.Destination.CAFile },
		"EERP pin is CA pin":  func(r *Request) { r.OFTP2.EERPPin = r.OFTP2.Destination.CASHA256 },
		"unpinned EERP":       func(r *Request) { r.OFTP2.EERPPin = "" },
		"lower-case code":     func(r *Request) { r.OFTP2.PartnerCode = "o0013partner" },
		"code too long":       func(r *Request) { r.OFTP2.StationCode = strings.Repeat("A", 26) },
		"same codes":          func(r *Request) { r.OFTP2.PartnerCode = r.OFTP2.StationCode },
		"dataset space":       func(r *Request) { r.OFTP2.Dataset = "ORDERS CSV" },
		"dataset too long":    func(r *Request) { r.OFTP2.Dataset = strings.Repeat("D", 27) },
		"description control": func(r *Request) { r.OFTP2.Description = "line\nbreak" },
		"description long":    func(r *Request) { r.OFTP2.Description = strings.Repeat("x", 65) },
		"SHA-1 suite":         func(r *Request) { r.OFTP2.CipherSuite = 2 },
		"SHA3 suite":          func(r *Request) { r.OFTP2.CipherSuite = 7 },
		"unsigned response":   func(r *Request) { r.OFTP2.ReceiverContract.Response = "eerp" },
		"no duplicates":       func(r *Request) { r.OFTP2.ReceiverContract.Duplicates = "none" },
		"transformed":         func(r *Request) { r.OFTP2.ReceiverContract.Payload = "text" },
		"contract 2":          func(r *Request) { r.OFTP2.ReceiverContract.Schema = 2 },
	} {
		r := Request{Filename: "orders.csv", OFTP2: oftp2Request()}
		change(&r)
		if _, _, err := requestDestination(r); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
}

func TestOFTP2DefinitionMintsOneVirtualFileIdentity(t *testing.T) {
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000001", Size: 2049, SHA256: strings.Repeat("d", 64)}
	spec := oftp2Spec(t, source)
	o := spec.OFTP2
	if o.Date != "20261204" || len(o.Time) != 10 || o.Time[:6] != "153045" || !validProtocolDefinition(spec) {
		t.Fatalf("identity %s %s valid %v", o.Date, o.Time, validProtocolDefinition(spec))
	}
	first := o.Time
	mintOFTP2Identity(spec, time.Now())
	if o.Time != first {
		t.Fatal("identity re-minted")
	}
	f := o.sfid(source, 0)
	if f.FileSize != 3 || f.OriginalSize != 3 || f.Format != 'U' || !f.SignedEERP || f.CipherSuite != 4 || f.Originator != "O0013FREIGHTCTL" || f.Destination != "O0013PARTNER" {
		t.Fatalf("SFID %+v", f)
	}
	for name, change := range map[string]func(*Definition){
		"time letters":   func(d *Definition) { d.OFTP2.Time = "153045abcd" },
		"hour 24":        func(d *Definition) { d.OFTP2.Time = "2430450001" },
		"short date":     func(d *Definition) { d.OFTP2.Date = "2026124" },
		"month 13":       func(d *Definition) { d.OFTP2.Date = "20261304" },
		"directory":      func(d *Definition) { d.Directory = "/inbox" },
		"also AS4":       func(d *Definition) { d.AS4 = as4Spec(t).AS4 },
		"encryption":     func(d *Definition) { d.Encryption = &store.EncryptionPolicy{} },
		"another schema": func(d *Definition) { d.Schema = 12 },
	} {
		bad := oftp2Spec(t, source)
		copied := *bad.OFTP2
		bad.OFTP2 = &copied
		change(bad)
		if validProtocolDefinition(bad) {
			t.Errorf("%s: valid", name)
		}
	}
	e := oftp2Effect(spec)
	if e.Protocol != "oftp2" || e.FinalPath != "ORDERS.CSV|20261204|"+o.Time || e.OFTP2.PasswordReference != secure.Digest([]byte(o.StationPassword)) ||
		e.OFTP2.EERPPin != o.EERPPin || e.OFTP2.Profile != oftp2Profile || e.Address != o.Destination.Address {
		t.Fatalf("effect %+v", e)
	}
	wire, _ := json.Marshal(e)
	if bytes.Contains(wire, []byte(o.StationPassword)) {
		t.Fatal("effect shows the password reference")
	}
}

// eerpFixture signs EERPs as the partner station would: an RSA-3072 key
// and a self-signed signing certificate made by openssl.
type eerpFixture struct {
	cert, key []byte
	pin       string
}

func newEERPFixture(t *testing.T) eerpFixture {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	// An explicit configuration: the host's openssl.cnf (LibreSSL on macOS
	// runners, OpenSSL 1.1 or 3 elsewhere) may add its own CA extensions to
	// req -x509 output, which the signer rightly refuses.
	config := "[req]\ndistinguished_name = dn\nx509_extensions = leaf\nprompt = no\n[dn]\nCN = oftp-partner-eerp\n" +
		"[leaf]\nkeyUsage = critical,digitalSignature\nbasicConstraints = critical,CA:FALSE\n"
	if err := os.WriteFile(filepath.Join(dir, "eerp.cnf"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	run("req", "-x509", "-config", "eerp.cnf", "-newkey", "rsa:3072", "-nodes", "-sha256", "-days", "1", "-keyout", "eerp.key", "-outform", "DER", "-out", "eerp.der")
	run("pkcs8", "-topk8", "-nocrypt", "-in", "eerp.key", "-outform", "DER", "-out", "eerp.p8")
	cert, err := os.ReadFile(filepath.Join(dir, "eerp.der"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "eerp.p8"))
	if err != nil {
		t.Fatal(err)
	}
	return eerpFixture{cert: cert, key: key, pin: secure.Digest(cert)}
}

func (f eerpFixture) eerp(t *testing.T, spec *Definition, suite int, hash []byte, sign bool) []byte {
	t.Helper()
	o := spec.OFTP2
	e := &oftp.EERP{Dataset: o.Dataset, Date: o.Date, Time: o.Time, Destination: o.StationCode, Originator: o.PartnerCode, Hash: hash}
	if sign {
		content, err := e.SignedContent()
		if err != nil {
			t.Fatal(err)
		}
		if e.Signature, err = secure.SignOFTPEERP(content, suite, f.cert, f.key, f.pin, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOFTP2ResponseVerdicts(t *testing.T) {
	content := bytes.Repeat([]byte("ORDER;4711\r\n"), 300)
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000001", Size: int64(len(content)), SHA256: secure.Digest(content)}
	partner, stranger := newEERPFixture(t), newEERPFixture(t)
	for _, suite := range []int{secure.OFTPSuiteAESSHA256, secure.OFTPSuiteAESSHA512} {
		spec := oftp2Spec(t, source)
		spec.OFTP2.CipherSuite, spec.OFTP2.EERPPin = suite, partner.pin
		dir := t.TempDir()
		spec.OFTP2.StationPassword, spec.OFTP2.EERPCertificate = filepath.Join(dir, "station.password"), filepath.Join(dir, "eerp.der")
		for path, data := range map[string][]byte{spec.OFTP2.StationPassword: []byte("STATION1\n"), spec.OFTP2.EERPCertificate: partner.cert} {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		trust, err := loadOFTP2Trust(spec, bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		defer trust.close()
		if string(trust.oftp2Password()) != "STATION1" {
			t.Fatalf("password %q", trust.oftp2Password())
		}
		h := secure.OFTPFileHash(suite)
		h.Write(content)
		sum := h.Sum(nil)
		if suite == secure.OFTPSuiteAESSHA256 && hex.EncodeToString(sum) != source.SHA256 {
			t.Fatal("suite 04 hash is not the accepted SHA-256")
		}
		other := oftp2Spec(t, source)
		other.OFTP2.Time = "0000000000"
		nerp := []byte("N" + pad26(spec.OFTP2.Dataset) + "      " + spec.OFTP2.Date + spec.OFTP2.Time + pad25(spec.OFTP2.StationCode) + pad25(spec.OFTP2.PartnerCode) + pad25(spec.OFTP2.PartnerCode) + "12" + "000" + "\x00\x00\x00\x00")
		for name, tc := range map[string]struct {
			raw  []byte
			want eerpVerdict
		}{
			"signed by the partner over the octets": {partner.eerp(t, spec, suite, sum, true), eerpValid},
			"unsigned":                              {partner.eerp(t, spec, suite, sum, false), eerpInvalid},
			"signed by another key":                 {stranger.eerp(t, spec, suite, sum, true), eerpInvalid},
			"over another hash":                     {partner.eerp(t, spec, suite, append(bytes.Clone(sum[:len(sum)-1]), sum[len(sum)-1]^1), true), eerpInvalid},
			"another virtual file":                  {partner.eerp(t, other, suite, sum, true), eerpOther},
			"our NERP":                              {nerp, nerpOurs},
			"garbage":                               {[]byte("Ex"), eerpOther},
		} {
			if got := verifyOFTP2Response(spec, trust, tc.raw, time.Now()); got != tc.want {
				t.Errorf("suite %d %s: verdict %d, want %d", suite, name, got, tc.want)
			}
		}
		// A changed password or certificate file blocks before anything leaves.
		os.WriteFile(spec.OFTP2.EERPCertificate, stranger.cert, 0o600)
		if _, err := loadOFTP2Trust(spec, bytes.NewReader(content)); err != secure.ErrOFTPTrust {
			t.Fatalf("changed EERP certificate: %v", err)
		}
		os.WriteFile(spec.OFTP2.EERPCertificate, partner.cert, 0o600)
		for _, bad := range []string{"", "lowercase", "TOOLONGPW", "SPA CE"} {
			os.WriteFile(spec.OFTP2.StationPassword, []byte(bad), 0o600)
			if _, err := loadOFTP2Trust(spec, bytes.NewReader(content)); err != secure.ErrOFTPTrust {
				t.Fatalf("password %q: %v", bad, err)
			}
		}
	}
}

func pad26(s string) string { return s + strings.Repeat(" ", 26-len(s)) }
func pad25(s string) string { return s + strings.Repeat(" ", 25-len(s)) }

func TestOFTP2ReceiptRoundTrip(t *testing.T) {
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000001", Size: 20, SHA256: strings.Repeat("d", 64)}
	spec := oftp2Spec(t, source)
	raw := oftp2Receipt(spec, oftp2Outcome{FileHash: source.SHA256, EERP: strings.Repeat("e", 64), Resent: true}, true)
	outcome, reconciled, err := historicalOFTP2Outcome(raw)
	if err != nil || !reconciled || !outcome.Resent || outcome.FileHash != source.SHA256 {
		t.Fatalf("%+v %v %v", outcome, reconciled, err)
	}
	if !bytes.Equal(oftp2Receipt(spec, outcome, reconciled), raw) {
		t.Fatal("receipt does not round trip")
	}
	var fields map[string]any
	json.Unmarshal(raw, &fields)
	if fields["business_acceptance"] != "unknown" || fields["code"] != "oftp2_eerp_verified" || len(raw) > 2048 {
		t.Fatalf("%s", raw)
	}
	for _, bad := range []string{`{}`, `{"eerp_sha256":"e","file_hash":"f"}`, `{"reconciled":true}`} {
		if _, _, err := historicalOFTP2Outcome(json.RawMessage(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// The expiry of the partner's TLS certificate, as the session that carried
// the file and brought the EERP back saw it, rides in the receipt only when
// there was one. It survives the rebuild the portable receipt compares
// exactly, keeps every contract's receipt inside the record's 2048-octet
// bound, and a malformed stored value is refused rather than carried.
func TestOFTP2ReceiptCarriesThePartnerCertificateExpiryTheSessionSaw(t *testing.T) {
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000001", Size: 20, SHA256: strings.Repeat("d", 64)}
	spec := oftp2Spec(t, source)
	base := oftp2Outcome{FileHash: strings.Repeat("f", 128), EERP: strings.Repeat("e", 64)}
	var fields map[string]any
	if _ = json.Unmarshal(oftp2Receipt(spec, base.withReceiverNotAfter(time.Time{}), false), &fields); fields["receiver_certificate_not_after"] != nil {
		t.Fatal("a receipt without a seen certificate named an expiry:", fields)
	}
	notAfter := time.Date(2027, 3, 1, 13, 0, 0, 500, time.FixedZone("CET", 3600))
	for name, contract := range map[string]func(*OFTP2Definition){
		"plain":      func(*OFTP2Definition) {},
		"compressed": func(d *OFTP2Definition) { d.ReceiverContract.Payload = oftp2CompressedPayload },
		"signed":     func(d *OFTP2Definition) { d.ReceiverContract.SignedBy = strings.Repeat("5", 64) },
		"encrypted":  func(d *OFTP2Definition) { d.ReceiverContract.EncryptedTo = strings.Repeat("6", 64) },
	} {
		variant := *spec
		d := *spec.OFTP2
		contract(&d)
		variant.OFTP2 = &d
		o := base.withReceiverNotAfter(notAfter)
		o.EnvelopeSize, o.EnvelopeSHA256 = 1<<40, strings.Repeat("7", 64)
		o.SignedSize, o.SignedSHA256 = 1<<40, strings.Repeat("8", 64)
		o.EncryptedSize, o.EncryptedSHA256 = 1<<40, strings.Repeat("9", 64)
		raw := oftp2Receipt(&variant, o, true)
		fields = nil
		if _ = json.Unmarshal(raw, &fields); fields["receiver_certificate_not_after"] != "2027-03-01T12:00:00Z" || len(raw) > 2048 {
			t.Fatalf("%s receipt (%d octets): %s", name, len(raw), raw)
		}
		outcome, reconciled, err := historicalOFTP2Outcome(raw)
		if err != nil || !reconciled || !bytes.Equal(oftp2Receipt(&variant, outcome, reconciled), raw) {
			t.Fatalf("%s receipt does not round trip: %v", name, err)
		}
		if _, _, err = historicalOFTP2Outcome([]byte(strings.Replace(string(raw), "2027-03-01T12:00:00Z", "soon", 1))); err == nil {
			t.Fatalf("%s: a malformed stored expiry was carried", name)
		}
	}
}

func TestOFTP2KeepsOnlyResponsesForThisStationFromThisPartner(t *testing.T) {
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000001", Size: 20, SHA256: strings.Repeat("d", 64)}
	spec := oftp2Spec(t, source)
	o := spec.OFTP2
	eerp := func(dataset, dest, orig string) []byte {
		raw, err := (&oftp.EERP{Dataset: dataset, Date: o.Date, Time: o.Time, Destination: dest, Originator: orig, Hash: []byte{1}}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// Another delivery's EERP from the same partner is kept: it names its
	// own virtual file.
	r := oftp2Response(spec, eerp("OTHER.CSV", o.StationCode, o.PartnerCode))
	if r == nil || r.Command != "EERP" || r.Dataset != "OTHER.CSV" || r.Date != o.Date || r.Time != o.Time || r.StationCode != o.StationCode ||
		r.PartnerCode != o.PartnerCode || r.SHA256 != secure.Digest(r.Response) {
		t.Fatalf("kept %+v", r)
	}
	nerp := []byte("N" + pad26(o.Dataset) + "      " + o.Date + o.Time + pad25(o.StationCode) + pad25(o.PartnerCode) + pad25(o.PartnerCode) + "12" + "000" + "\x00\x00\x00\x00")
	if r = oftp2Response(spec, nerp); r == nil || r.Command != "NERP" || r.Dataset != o.Dataset {
		t.Fatalf("NERP %+v", r)
	}
	for name, raw := range map[string][]byte{
		"for another station":  eerp(o.Dataset, "O0013OTHER", o.PartnerCode),
		"from another partner": eerp(o.Dataset, o.StationCode, "O0013OTHER"),
		"routed through a hub": eerp(o.Dataset, o.PartnerCode, o.StationCode),
		"not a response":       []byte("CD"),
		"truncated EERP":       eerp(o.Dataset, o.StationCode, o.PartnerCode)[:40],
		"truncated NERP":       nerp[:len(nerp)-1],
	} {
		if r := oftp2Response(spec, raw); r != nil {
			t.Errorf("%s: kept %+v", name, r)
		}
	}
}

// A signed and compressed send is CompressedData around SignedData around
// the accepted octets (RFC 5024 §6.1: sign, then compress); the SFID says
// both, the signed EERP hashes the outer envelope, and the receipt names
// the compressed envelope only.
func TestOFTP2SignedAndCompressedEnvelope(t *testing.T) {
	content := bytes.Repeat([]byte("DESADV;9119;PALLET-42;600;PCS\r\n"), 4000)
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000002", Size: int64(len(content)), SHA256: secure.Digest(content)}
	partner, signer := newEERPFixture(t), newEERPFixture(t)
	spec := oftp2Spec(t, source)
	dir := t.TempDir()
	spec.OFTP2.CipherSuite, spec.OFTP2.EERPPin = secure.OFTPSuiteAESSHA256, partner.pin
	spec.OFTP2.ReceiverContract.Payload, spec.OFTP2.ReceiverContract.SignedBy = oftp2CompressedPayload, signer.pin
	spec.OFTP2.StationPassword, spec.OFTP2.EERPCertificate = filepath.Join(dir, "station.password"), filepath.Join(dir, "eerp.der")
	spec.OFTP2.FileSigningCertificate, spec.OFTP2.FileSigningKey = filepath.Join(dir, "sign.der"), filepath.Join(dir, "sign.p8")
	for path, data := range map[string][]byte{spec.OFTP2.StationPassword: []byte("STATION1\n"), spec.OFTP2.EERPCertificate: partner.cert,
		spec.OFTP2.FileSigningCertificate: signer.cert, spec.OFTP2.FileSigningKey: signer.key} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !spec.OFTP2.Valid(source) {
		t.Fatal("a signed and compressed request is refused")
	}
	trust, err := loadOFTP2Trust(spec, bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	defer trust.close()
	first, _ := io.ReadAll(trust.envelope(bytes.NewReader(content)))
	again, _ := io.ReadAll(trust.envelope(bytes.NewReader(content)))
	if !bytes.Equal(first, again) || int64(len(first)) != trust.envelopeSize || secure.Digest(first) != trust.envelopeSHA256 ||
		hex.EncodeToString(trust.fileHash) != trust.envelopeSHA256 || len(first) >= len(content)/10 {
		t.Fatalf("envelope %d octets (announced %d), repeatable %v", len(first), trust.envelopeSize, bytes.Equal(first, again))
	}
	inner, err := secure.OpenCMSCompressed(bytes.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	original, err := secure.OpenCMSSigned(inner, secure.OFTPSuiteAESSHA256, signer.cert, signer.pin, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(original); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("unpacked %d octets: %v", len(got), err)
	}
	if f := spec.OFTP2.sfid(source, trust.envelopeSize); f.Security != 2 || f.Compression != 1 || f.Envelope != 1 || f.FileSize != (trust.envelopeSize+1023)/1024 {
		t.Fatalf("sfid %+v", f)
	}
	receipt := map[string]any{}
	json.Unmarshal(oftp2Receipt(spec, trust.outcome([]byte("E"), false), false), &receipt)
	if receipt["compressed_sha256"] != trust.envelopeSHA256 || receipt["signed_sha256"] != nil {
		t.Fatalf("receipt %v", receipt)
	}
}

// An encrypted send names the partner certificate by reference and pin,
// uses an AES suite, and announces encryption over whatever else it
// carries; its receipt names only the sealed envelope.
func TestOFTP2EncryptedRequestAndReceipt(t *testing.T) {
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000003", Size: 4096, SHA256: strings.Repeat("e", 64)}
	encrypted := func() *Definition {
		spec := oftp2Spec(t, source)
		spec.OFTP2.ReceiverContract.EncryptedTo = spec.OFTP2.EERPPin
		spec.OFTP2.FileEncryptionCertificate = spec.OFTP2.EERPCertificate
		return spec
	}
	if spec := encrypted(); !spec.OFTP2.Valid(source) {
		t.Fatal("an encrypted request to the EERP certificate is refused")
	}
	for name, change := range map[string]func(*OFTP2Definition){
		"no reference":       func(d *OFTP2Definition) { d.FileEncryptionCertificate = "" },
		"reference only":     func(d *OFTP2Definition) { d.ReceiverContract.EncryptedTo = "" },
		"CA reference":       func(d *OFTP2Definition) { d.FileEncryptionCertificate = d.Destination.CAFile },
		"password reference": func(d *OFTP2Definition) { d.FileEncryptionCertificate = d.StationPassword },
		"CA pin":             func(d *OFTP2Definition) { d.ReceiverContract.EncryptedTo = d.Destination.CASHA256 },
		"3DES suite":         func(d *OFTP2Definition) { d.CipherSuite = secure.OFTPSuite3DESSHA256 },
		"bad pin":            func(d *OFTP2Definition) { d.ReceiverContract.EncryptedTo = "x" },
	} {
		spec := encrypted()
		change(spec.OFTP2)
		if spec.OFTP2.Valid(source) {
			t.Errorf("%s: accepted", name)
		}
	}
	spec := encrypted()
	spec.OFTP2.ReceiverContract.Payload = oftp2CompressedPayload
	spec.OFTP2.ReceiverContract.SignedBy = strings.Repeat("d", 64)
	spec.OFTP2.FileSigningCertificate, spec.OFTP2.FileSigningKey = "/private/sign.der", "/private/sign.p8"
	if !spec.OFTP2.Valid(source) {
		t.Fatal("signed, compressed and encrypted is refused")
	}
	if f := spec.OFTP2.sfid(source, 5000); f.Security != 3 || f.Compression != 1 || f.Envelope != 1 || f.FileSize != 5 {
		t.Fatalf("sfid %+v", f)
	}
	trust := &oftp2Trust{envelopeSize: 5000, envelopeSHA256: strings.Repeat("f", 64), encryptedFile: true, fileHash: []byte{1}}
	receipt := map[string]any{}
	json.Unmarshal(oftp2Receipt(spec, trust.outcome([]byte("E"), false), false), &receipt)
	if receipt["encrypted_sha256"] != trust.envelopeSHA256 || receipt["encrypted_size_bytes"] != float64(5000) ||
		receipt["compressed_sha256"] != nil || receipt["signed_sha256"] != nil {
		t.Fatalf("receipt %v", receipt)
	}
}

// Secure authentication names this station's certificate pin with its
// certificate and key references, distinct from the partner's.
func TestOFTP2AuthenticationRequest(t *testing.T) {
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000004", Size: 10, SHA256: strings.Repeat("e", 64)}
	proving := func() *Definition {
		spec := oftp2Spec(t, source)
		spec.OFTP2.ReceiverContract.AuthenticatedBy = strings.Repeat("d", 64)
		spec.OFTP2.AuthenticationCertificate, spec.OFTP2.AuthenticationKey = "/private/auth.der", "/private/auth.p8"
		return spec
	}
	if !proving().OFTP2.Valid(source) {
		t.Fatal("an authenticating request is refused")
	}
	shared := proving()
	shared.OFTP2.ReceiverContract.SignedBy = shared.OFTP2.ReceiverContract.AuthenticatedBy
	shared.OFTP2.FileSigningCertificate, shared.OFTP2.FileSigningKey = shared.OFTP2.AuthenticationCertificate, shared.OFTP2.AuthenticationKey
	if !shared.OFTP2.Valid(source) {
		t.Fatal("the signing identity cannot also authenticate")
	}
	for name, change := range map[string]func(*OFTP2Definition){
		"no key":          func(d *OFTP2Definition) { d.AuthenticationKey = "" },
		"no pin":          func(d *OFTP2Definition) { d.ReceiverContract.AuthenticatedBy = "" },
		"partner's pin":   func(d *OFTP2Definition) { d.ReceiverContract.AuthenticatedBy = d.EERPPin },
		"CA pin":          func(d *OFTP2Definition) { d.ReceiverContract.AuthenticatedBy = d.Destination.CASHA256 },
		"EERP reference":  func(d *OFTP2Definition) { d.AuthenticationCertificate = d.EERPCertificate },
		"same reference":  func(d *OFTP2Definition) { d.AuthenticationKey = d.AuthenticationCertificate },
		"password as key": func(d *OFTP2Definition) { d.AuthenticationKey = d.StationPassword },
	} {
		spec := proving()
		change(spec.OFTP2)
		if spec.OFTP2.Valid(source) {
			t.Errorf("%s: accepted", name)
		}
	}
}
