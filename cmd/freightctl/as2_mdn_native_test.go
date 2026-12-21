//go:build cmspeer

package main

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestNativeAS2MDNVerification(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	runOpenSSL := func(args ...string) {
		t.Helper()
		command := exec.CommandContext(ctx, "openssl", args...)
		command.Dir = dir
		if err := command.Run(); err != nil {
			t.Fatalf("independent OpenSSL %s failed: %v", args[0], err)
		}
	}
	writePrivate := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	readFile := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	createSigner := func(name string) {
		t.Helper()
		runOpenSSL("req", "-new", "-newkey", "rsa:3072", "-noenc", "-x509", "-sha256", "-days", "1",
			"-subj", "/CN=freightctl-AS2-"+name, "-addext", "basicConstraints=critical,CA:FALSE",
			"-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=emailProtection",
			"-keyout", name+".key", "-out", name+".pem")
	}
	createSigner("peer")
	runOpenSSL("x509", "-in", "peer.pem", "-outform", "DER", "-out", "peer.der")
	cert := writePrivate("pinned.der", string(readFile("peer.der")))
	const messageID = "<freightctl-test@peer.example>"
	const original = "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\nabc\x00\r\n"
	writePrivate("original.mime", original)
	runOpenSSL("dgst", "-sha256", "-binary", "-out", "original-mic.bin", "original.mime")
	mic := base64.StdEncoding.EncodeToString(readFile("original-mic.bin"))
	const disposition = "automatic-action/MDN-sent-automatically; processed"
	report := strings.Join([]string{
		`Content-Type: multipart/report; report-type=disposition-notification; boundary="freightctl-mdn"`,
		"MIME-Version: 1.0", "", "--freightctl-mdn", "Content-Type: text/plain", "",
		"Received by the AS2 peer.", "--freightctl-mdn", "Content-Type: message/disposition-notification",
		"Content-Transfer-Encoding: 7bit", "", "Reporting-UA: peer", "Original-Recipient: rfc822; freightctl-peer",
		"Final-Recipient: rfc822; freightctl-peer", "Original-Message-ID: " + messageID,
		"Disposition: " + disposition, "Received-Content-MIC: " + mic + ", sha-256",
		"", "--freightctl-mdn--", "",
	}, "\r\n")
	signed := func(contents, algorithm string, extra ...string) (string, string) {
		t.Helper()
		path := writePrivate("report.mime", contents)
		args := []string{"cms", "-sign", "-binary", "-in", "report.mime", "-signer", "peer.pem",
			"-inkey", "peer.key", "-md", algorithm, "-outform", "DER", "-out", "generated.der"}
		runOpenSSL(append(args, extra...)...)
		return path, writePrivate("signature.der", string(readFile("generated.der")))
	}
	expectation := map[string]any{
		"schema_version": 1, "original_message_id": messageID, "final_recipient": "freightctl-peer",
		"content_mic_sha256": secure.Digest([]byte(original)), "signer_certificate_sha256": secure.Digest(readFile("peer.der")),
	}
	request := func() string {
		t.Helper()
		wire, err := json.Marshal(expectation)
		if err != nil {
			t.Fatal(err)
		}
		return writePrivate("request.json", string(wire))
	}
	arguments := func(path, signature string) []string {
		t.Helper()
		return []string{"--request-file", request(), "--report-file", path,
			"--signature-file", signature, "--signer-certificate-file", cert}
	}
	verify := func(path, signature string) (string, error) {
		t.Helper()
		output := new(bytes.Buffer)
		err := verifyAS2MDN(arguments(path, signature), output)
		return output.String(), err
	}

	path, signature := signed(report, "sha256")
	wire, err := verify(path, signature)
	var result struct {
		Disposition        string `json:"disposition"`
		ReportSHA256       string `json:"signed_report_sha256"`
		ContentMIC         string `json:"content_mic_sha256"`
		ReceiverDurability string `json:"receiver_durability"`
		BusinessAcceptance string `json:"business_acceptance"`
	}
	if err != nil || json.Unmarshal([]byte(wire), &result) != nil ||
		result.Disposition != "processed" || result.ReportSHA256 != secure.Digest([]byte(report)) ||
		result.ContentMIC != expectation["content_mic_sha256"] || result.ReceiverDurability != "unknown" || result.BusinessAcceptance != "unknown" ||
		strings.Contains(wire, messageID) || strings.Contains(wire, "freightctl-peer") {
		t.Fatalf("stock SHA-256 CMS receipt did not verify with the exact wire bindings: %v", err)
	}
	childArgs := append([]string{"-test.run=^TestAS2CommandProcess$", "--", "as2-mdn-verify"}, arguments(path, signature)...)
	if actual, err := exec.CommandContext(ctx, os.Args[0], childArgs...).Output(); err != nil || string(actual) != wire {
		t.Fatalf("native CLI command failed to produce the same verified receipt: %v", err)
	}
	if err := secure.VerifyAS2DetachedCMS([]byte(report), readFile("signature.der"), readFile("peer.der"),
		expectation["signer_certificate_sha256"].(string), time.Now().Add(48*time.Hour)); err == nil {
		t.Fatal("signed receipt survived expiration of the pinned certificate")
	}

	runOpenSSL("cms", "-sign", "-binary", "-crlfeol", "-in", "report.mime", "-signer", "peer.pem",
		"-inkey", "peer.key", "-md", "sha256", "-outform", "SMIME", "-out", "generated.mime")
	runOpenSSL("cms", "-cmsout", "-inform", "SMIME", "-in", "generated.mime", "-outform", "DER", "-out", "captured.der")
	capture := string(readFile("generated.mime"))
	capturedDER := string(readFile("captured.der"))
	wantCapture, err := verify(path, writePrivate("capture-signature.der", capturedDER))
	if err != nil {
		t.Fatalf("OpenSSL detached the captured signature from the original MIME bytes: %v", err)
	}
	captureArgs := func(receipt string) []string {
		t.Helper()
		return []string{"--request-file", request(), "--receipt-file", writePrivate("receipt.mime", receipt), "--signer-certificate-file", cert}
	}
	verifyCapture := func(receipt string) (string, error) {
		t.Helper()
		output := new(bytes.Buffer)
		err := verifyAS2MDN(captureArgs(receipt), output)
		return output.String(), err
	}
	childArgs = append([]string{"-test.run=^TestAS2CommandProcess$", "--", "as2-mdn-verify"}, captureArgs(capture)...)
	if actual, err := exec.CommandContext(ctx, os.Args[0], childArgs...).Output(); err != nil || string(actual) != wantCapture {
		t.Fatalf("native CLI changed the signed entity or result from the complete OpenSSL receipt: %v", err)
	}
	const binaryEnvelope = "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha256; boundary=freightctl-signed\r\n\r\n"
	const binaryFirst = "--freightctl-signed \t\r\n"
	const binarySecond = "\r\n--freightctl-signed\r\nContent-Type: application/pkcs7-signature\r\n"
	const binaryClose = "\r\n--freightctl-signed--\r\n"
	binaryCapture := binaryEnvelope + binaryFirst + report + binarySecond +
		"Content-Transfer-Encoding: binary\r\n\r\n" + capturedDER + binaryClose
	streamed := streamingAS2ReceiptFixture(t, []byte(capturedDER))
	streamedCapture := binaryEnvelope + "Date: Thu, 19 Nov 2026 04:44:08 +0000 (UTC)\r\n\r\n" + binaryFirst + report + binarySecond +
		"Content-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(streamed) + binaryClose
	var streamingResult struct {
		ReportSHA256    string `json:"signed_report_sha256"`
		SignatureSHA256 string `json:"signature_sha256"`
		ContentMIC      string `json:"content_mic_sha256"`
	}
	if out, err := verifyCapture(streamedCapture); err != nil || json.Unmarshal([]byte(out), &streamingResult) != nil ||
		streamingResult.ReportSHA256 != secure.Digest([]byte(report)) || streamingResult.SignatureSHA256 != secure.Digest(streamed) ||
		streamingResult.ContentMIC != expectation["content_mic_sha256"] {
		t.Fatalf("bounded streaming receipt did not retain the exact signature and MIC: %v", err)
	}
	if secure.VerifyAS2DetachedCMS([]byte(report), streamed, readFile("peer.der"), expectation["signer_certificate_sha256"].(string), time.Now()) == nil {
		t.Fatal("the detached non-receipt verifier admitted streaming wrappers")
	}
	for _, invalid := range [][]byte{streamed[:len(streamed)-2], append(bytes.Clone(streamed), 0, 0)} {
		if _, err := verify(path, writePrivate("invalid-stream.bin", string(invalid))); err == nil {
			t.Fatal("a streamed receipt with an invalid wrapper terminator verified")
		}
	}
	if _, err := verify(writePrivate("changed-stream-report.mime", strings.Replace(report, "Received by", "Changed by", 1)), writePrivate("streamed.bin", string(streamed))); err == nil {
		t.Fatal("a streamed receipt verified after its signed report was changed")
	}
	for _, accepted := range []string{
		binaryCapture,
		strings.Replace(binaryCapture, "Content-Transfer-Encoding: binary\r\n", "", 1),
		capture + "\r\nUnsigned epilogue\r\n",
	} {
		if out, err := verifyCapture(accepted); err != nil || out != wantCapture {
			t.Fatalf("MIME framing changed the verified report or signature bytes: %v", err)
		}
	}
	_, signatureWire, found := strings.Cut(capture, "\r\nContent-Type: application/pkcs7-signature")
	if !found {
		t.Fatal("stock OpenSSL omitted its signature part")
	}
	_, encodedSignature, found := strings.Cut(signatureWire, "\r\n\r\n")
	if !found || encodedSignature == "" {
		t.Fatal("stock OpenSSL omitted its base64 signature body")
	}
	encodedStart := len(capture) - len(encodedSignature)
	for index, changed := range []string{
		strings.Replace(capture, "Received by the AS2 peer.", "Rejected by the AS2 peer.", 1),
		strings.Replace(capture, report, strings.TrimSuffix(report, "\r\n"), 1),
		strings.Replace(capture, `micalg="sha-256"`, `micalg="sha-512"`, 1),
		strings.Replace(capture, `protocol="application/pkcs7-signature"`, `protocol="application/x-pkcs7-signature"`, 1),
		strings.Replace(capture, "Content-Transfer-Encoding: base64", "Content-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: binary", 1),
		capture[:encodedStart] + "!" + encodedSignature,
		capture[:encodedStart] + "\r" + encodedSignature,
		"Content-Type: text/plain\r\n" + capture,
		strings.TrimSuffix(binaryCapture, binaryClose),
		strings.TrimSuffix(binaryCapture, binaryClose) + "\r\n--freightctl-signed\r\n\r\nextra" + binaryClose,
		capture + strings.Repeat(" ", 128<<10),
	} {
		if changed == capture {
			t.Fatalf("receipt fixture %d changed no bytes", index)
		}
		if out, err := verifyCapture(changed); err == nil || out != "" {
			t.Fatalf("ambiguous, unsupported or changed signed capture %d produced evidence", index)
		}
	}
	if output := new(bytes.Buffer); verifyAS2MDN(append(captureArgs(capture), "--report-file", path, "--signature-file", signature), output) == nil || output.Len() != 0 {
		t.Fatal("the CLI accepted competing sources for the signed receipt")
	}
	t.Log("stock OpenSSL complete MIME receipt matched its detached report and signature")

	refused := func(path, signature string) {
		t.Helper()
		if out, err := verify(path, signature); err == nil || out != "" {
			t.Fatalf("untrusted report produced verified receipt output for %s and %s", filepath.Base(path), filepath.Base(signature))
		}
	}
	refused(writePrivate("changed.mime", strings.Replace(report, "Received by", "Refused by", 1)), signature)
	createSigner("other")
	runOpenSSL("cms", "-sign", "-binary", "-in", "report.mime", "-signer", "other.pem",
		"-inkey", "other.key", "-md", "sha256", "-outform", "DER", "-out", "other.der")
	refused(path, writePrivate("other-signature.der", string(readFile("other.der"))))
	expectation["signer_certificate_sha256"] = secure.Digest([]byte("unrelated pin"))
	refused(path, signature)
	expectation["signer_certificate_sha256"] = secure.Digest(readFile("peer.der"))
	expectation["content_mic_sha256"] = secure.Digest([]byte("different original content"))
	refused(path, signature)
	expectation["content_mic_sha256"] = secure.Digest([]byte(original))
	expectation["original_message_id"] = "<wrong@peer.example>"
	refused(path, signature)
	expectation["original_message_id"] = messageID
	expectation["final_recipient"] = "different-recipient"
	refused(path, signature)
	expectation["final_recipient"] = "freightctl-peer"
	for _, contents := range []string{
		strings.Replace(report, disposition, disposition+"/warning: duplicate-document", 1),
		strings.Replace(report, disposition, disposition+"/error: authentication-failed", 1),
		strings.Replace(report, disposition, "automatic-action/MDN-sent-automatically; failed", 1),
		strings.Replace(report, "Received-Content-MIC: ", "Error: upstream refused\r\nReceived-Content-MIC: ", 1),
		strings.Replace(report, "Received-Content-MIC: ", "Original-Message-ID: "+messageID+"\r\nReceived-Content-MIC: ", 1),
		strings.Replace(report, ", sha-256", ", sha-1", 1),
		strings.ReplaceAll(report, "\r\n", "\n"),
	} {
		path, signature = signed(contents, "sha256")
		refused(path, signature)
	}
	path, signature = signed(report, "sha512")
	refused(path, signature)
	path, signature = signed(report, "sha256", "-nodetach")
	refused(path, signature)
	path, signature = signed(report, "sha256", "-noattr")
	refused(path, signature)
	path, signature = signed(report, "sha256", "-nocerts")
	if out, err := verify(path, signature); err != nil {
		t.Fatalf("stock certificate-free CMS receipt did not verify against the pinned peer: %v", err)
	} else {
		var certless struct {
			Disposition  string `json:"disposition"`
			ReportSHA256 string `json:"signed_report_sha256"`
			ContentMIC   string `json:"content_mic_sha256"`
		}
		if json.Unmarshal([]byte(out), &certless) != nil || certless.Disposition != "processed" ||
			certless.ReportSHA256 != secure.Digest([]byte(report)) || certless.ContentMIC != expectation["content_mic_sha256"] {
			t.Fatal("stock certificate-free CMS receipt lost the signed report or original message binding")
		}
	}
	refused(writePrivate("changed-certless.mime", strings.Replace(report, "Received by", "Refused by", 1)), signature)

	const dispositionProfile = "as2-signed-disposition-sha256-v1"
	type observedDisposition struct {
		Profile            string `json:"profile"`
		Disposition        string `json:"disposition"`
		MICStatus          string `json:"content_mic_status"`
		MIC                string `json:"content_mic_sha256"`
		ErrorCode          string `json:"error_code"`
		ReceiverDurability string `json:"receiver_durability"`
		BusinessAcceptance string `json:"business_acceptance"`
	}
	noMIC := strings.Replace(report, "Received-Content-MIC: "+mic+", sha-256\r\n", "", 1)
	warning := strings.Replace(report, disposition, disposition+"/warning: peer-private note", 1)
	processingError := strings.Replace(noMIC, disposition, disposition+"/error: decryption-failed", 1)
	failed := strings.Replace(noMIC, disposition, "manual-action/MDN-sent-manually; failed/failure: private rejection", 1)
	for _, tc := range []struct {
		report, disposition, micStatus, errorCode string
	}{
		{report, "processed", "matched", ""},
		{warning, "processed/warning", "matched", ""},
		{processingError, "processed/error", "absent", "decryption-failed"},
		{failed, "failed", "absent", ""},
	} {
		path, signature = signed(tc.report, "sha256")
		out := new(bytes.Buffer)
		err := verifyAS2MDN(append(arguments(path, signature), "--receipt-profile", dispositionProfile), out)
		var observed observedDisposition
		if err != nil || json.Unmarshal(out.Bytes(), &observed) != nil ||
			observed.Profile != dispositionProfile || observed.Disposition != tc.disposition ||
			observed.MICStatus != tc.micStatus || observed.ErrorCode != tc.errorCode ||
			observed.ReceiverDurability != "unknown" || observed.BusinessAcceptance != "unknown" {
			t.Fatalf("signed disposition %s did not produce the bounded peer result: %v", tc.disposition, err)
		}
		if tc.micStatus == "matched" && observed.MIC != expectation["content_mic_sha256"] ||
			tc.micStatus == "absent" && observed.MIC != "" ||
			strings.Contains(out.String(), "peer-private") || strings.Contains(out.String(), "private rejection") {
			t.Fatal("signed disposition overstated integrity or disclosed the free-text peer note")
		}
	}
	for _, changed := range []string{
		noMIC,
		strings.Replace(warning, mic, base64.StdEncoding.EncodeToString(make([]byte, 32)), 1),
		strings.Replace(processingError, messageID, "<changed@peer.example>", 1),
		strings.Replace(processingError, "Disposition: ", "Warning: contradiction\r\nDisposition: ", 1),
		strings.Replace(processingError, "/error: decryption-failed", "/unknown: peer-private note", 1),
	} {
		path, signature = signed(changed, "sha256")
		output := new(bytes.Buffer)
		if err := verifyAS2MDN(append(arguments(path, signature), "--receipt-profile", dispositionProfile), output); err == nil || output.Len() != 0 {
			t.Fatal("invalid or inconsistent signed disposition produced an observation")
		}
	}
	// A stock peer signs canonical text, then emits bare LF in only the
	// human text of a negative receipt. This explicit profile verifies the
	// canonical signed bytes but never upgrades a changed positive report.
	canonicalError := strings.Replace(processingError, "Received by the AS2 peer.",
		"Received by the AS2 peer.\r\nstock diagnostic", 1)
	_, signature = signed(canonicalError, "sha256")
	certBytes := readFile("peer.der")
	expected := as2.ExpectedMDN{Schema: 1, OriginalMessageID: messageID, FinalRecipient: "freightctl-peer",
		ContentMIC: secure.Digest([]byte(original)), SignerPin: secure.Digest(certBytes)}
	bareLF := strings.Replace(canonicalError, "\r\nstock diagnostic", "\nstock diagnostic", 1)
	if _, err := as2.VerifyMDN(as2.DispositionProfile, expected, []byte(bareLF), readFile("signature.der"), certBytes, time.Now()); err == nil {
		t.Fatal("the exact receipt profile accepted a changed signed report")
	}
	verified, err := as2.VerifyMDN(as2.CanonicalDispositionProfile, expected, []byte(bareLF), readFile("signature.der"), certBytes, time.Now())
	if err != nil || verified.Disposition != "processed/error" || verified.ErrorCode != "decryption-failed" ||
		verified.ReportSHA256 != secure.Digest([]byte(canonicalError)) || verified.ContentMICStatus != "absent" {
		t.Fatalf("selected canonical negative receipt did not authenticate the complete report: %v", err)
	}
	for _, changed := range []string{
		strings.Replace(bareLF, "Original-Message-ID:", "Original-Message-ID: changed-", 1),
		strings.Replace(bareLF, "Disposition:", "Disposition:\n", 1),
		strings.Replace(bareLF, "\nstock diagnostic", "\rstock diagnostic", 1),
	} {
		if _, err := as2.VerifyMDN(as2.CanonicalDispositionProfile, expected, []byte(changed), readFile("signature.der"), certBytes, time.Now()); err == nil {
			t.Fatal("canonical profile accepted changed machine data or misplaced line ending")
		}
	}
	canonicalPositive := strings.Replace(report, "Received by the AS2 peer.", "Received by the AS2 peer.\r\nstock diagnostic", 1)
	_, signature = signed(canonicalPositive, "sha256")
	positiveBareLF := strings.Replace(canonicalPositive, "\r\nstock diagnostic", "\nstock diagnostic", 1)
	if _, err := as2.VerifyMDN(as2.CanonicalDispositionProfile, expected, []byte(positiveBareLF), readFile("signature.der"), certBytes, time.Now()); err == nil {
		t.Fatal("canonical compatibility upgraded a changed positive receipt")
	}
	signed(processingError, "sha256")
	runOpenSSL("cms", "-sign", "-binary", "-crlfeol", "-in", "report.mime", "-signer", "peer.pem",
		"-inkey", "peer.key", "-md", "sha256", "-outform", "SMIME", "-out", "negative.mime")
	cmd := append([]string{"-test.run=^TestAS2CommandProcess$", "--", "as2-mdn-verify"},
		captureArgs(string(readFile("negative.mime")))...)
	cmd = append(cmd, "--receipt-profile", dispositionProfile)
	out, err := exec.CommandContext(ctx, os.Args[0], cmd...).Output()
	var observed observedDisposition
	if err != nil || json.Unmarshal(out, &observed) != nil || observed.Disposition != "processed/error" ||
		observed.MICStatus != "absent" || observed.ErrorCode != "decryption-failed" {
		t.Fatalf("CLI full signed capture failed to observe the authenticated error: %v", err)
	}
	t.Log("signed AS2 warnings and failures retained their disposition without upgrading acceptance")
}

func streamingAS2ReceiptFixture(t *testing.T, der []byte) []byte {
	t.Helper()
	fields := func(wire []byte, count int) []asn1.RawValue {
		t.Helper()
		values := make([]asn1.RawValue, count)
		var err error
		for i := range values {
			wire, err = asn1.Unmarshal(wire, &values[i])
			if err != nil {
				t.Fatal(err)
			}
		}
		if len(wire) != 0 {
			t.Fatal("unexpected OpenSSL fixture fields")
		}
		return values
	}
	stream := func(tag byte, parts ...[]byte) []byte {
		return append(append([]byte{tag, 0x80}, bytes.Join(parts, nil)...), 0, 0)
	}
	outer := fields(fields(der, 1)[0].Bytes, 2)
	signed := fields(fields(outer[1].Bytes, 1)[0].Bytes, 5)
	wrapper := stream(0x30, signed[0].FullBytes, signed[1].FullBytes, stream(0x30, signed[2].Bytes),
		stream(0xa0, signed[3].Bytes), signed[4].FullBytes)
	return stream(0x30, outer[0].FullBytes, stream(0xa0, wrapper))
}

func TestAS2CommandProcess(t *testing.T) {
	index := slices.Index(os.Args, "--")
	if index < 0 || index+1 >= len(os.Args) {
		return
	}
	switch os.Args[index+1] {
	case "as2-mdn-verify", "as2-message-open", "as2-message-seal", "as2-outbound-prepare", "as2-outbound-export":
	case "delivery-create", "delivery-approve", "delivery-retry", "delivery-work", "delivery-reconcile", "delivery-receipt-export", "delivery-status":
	case "as2-mdn-export", "estate-receipts-export":
	case "serve-as2", "serve-as2-mdn", "as2-inbound-mdn-status", "as2-inbound-mdn-work", "as2-inbound-mdn-cancel":
	default:
		return
	}
	if err := run(os.Args[index+1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}
