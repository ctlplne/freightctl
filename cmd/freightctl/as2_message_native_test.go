//go:build cmspeer

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestNativeAS2EncryptedMessage(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ssl := func(args ...string) {
		t.Helper()
		command := exec.CommandContext(ctx, "openssl", args...)
		command.Dir = dir
		if err := command.Run(); err != nil {
			t.Fatalf("independent OpenSSL %s failed: %v", args[0], err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	generateAS2PeerCertificate(ssl, "sender", "digitalSignature")
	generateAS2PeerCertificate(ssl, "recipient", "keyEncipherment")
	generateAS2PeerCertificate(ssl, "other", "digitalSignature")
	entity := []byte("Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\nAS2 fixture\x00\xff\r\n")
	write("source.mime", entity)
	ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "source.mime", "-signer", "sender.pem",
		"-inkey", "sender.key", "-md", "sha256", "-outform", "SMIME", "-out", "signed.mime")
	encrypt := func(source, destination, scheme, maskHash string) {
		t.Helper()
		ssl("cms", "-encrypt", "-binary", "-in", source, "-outform", "DER", "-out", destination, scheme,
			"-recip", "recipient.pem", "-keyopt", "rsa_padding_mode:oaep",
			"-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:"+maskHash)
	}
	encrypt("signed.mime", "envelope.der", "-aes-256-gcm", "sha256")
	ssl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", "envelope.der", "-recip", "recipient.pem",
		"-inkey", "recipient.key", "-out", "peer-opened.mime")
	if !bytes.Equal(read("peer-opened.mime"), read("signed.mime")) {
		t.Fatal("independent encrypted fixture did not retain the signed MIME entity")
	}
	request := as2.MessageRequest{Schema: 1,
		RecipientPin: secure.Digest(read("recipient.der")), SignerPin: secure.Digest(read("sender.der"))}
	saveRequest := func(value as2.MessageRequest) {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		write("request.json", data)
	}
	saveRequest(request)
	args := func(message, signer, key, output string) []string {
		return []string{
			"--request-file", filepath.Join(dir, "request.json"), "--message-file", filepath.Join(dir, message),
			"--recipient-certificate-file", filepath.Join(dir, "recipient.der"), "--recipient-key-file", filepath.Join(dir, key),
			"--signer-certificate-file", filepath.Join(dir, signer), "--output", filepath.Join(dir, output),
		}
	}
	native := append([]string{"-test.run=^TestAS2CommandProcess$", "--", "as2-message-open"},
		args("envelope.der", "sender.der", "recipient.pkcs8", "published.mime")...)
	result, err := exec.CommandContext(ctx, os.Args[0], native...).Output()
	var observed as2.MessageObservation
	if err != nil || json.Unmarshal(result, &observed) != nil || observed.Profile != as2.EncryptedMessageProfile ||
		observed.EnvelopeSHA != secure.Digest(read("envelope.der")) || observed.EntitySHA != secure.Digest(entity) ||
		observed.EntitySize != int64(len(entity)) || observed.RecipientPin != request.RecipientPin || observed.SignerPin != request.SignerPin {
		t.Fatalf("native CLI did not bind the encrypted message to both certificate pins and the exact signed MIME entity: %v", err)
	}
	published := filepath.Join(dir, "published.mime")
	info, err := os.Stat(published)
	if err != nil || info.Mode().Perm() != 0400 || !bytes.Equal(read("published.mime"), entity) || bytes.Contains(result, []byte("AS2 fixture")) {
		t.Fatal("verified output was not an exact owner-read-only MIME entity")
	}
	refused := func(message, signer, key string) {
		t.Helper()
		out := new(bytes.Buffer)
		if err := runAS2Message(ctx, "as2-message-open", args(message, signer, key, "refused.mime"), out); err == nil || out.Len() != 0 {
			t.Fatal("refused encryption or signature produced success output")
		}
		if _, err := os.Lstat(filepath.Join(dir, "refused.mime")); !os.IsNotExist(err) {
			t.Fatal("refused ciphertext or signature published a file")
		}
	}
	tampered := read("envelope.der")
	tampered[len(tampered)-1] ^= 1
	write("changed-tag.der", tampered)
	refused("changed-tag.der", "sender.der", "recipient.pkcs8")
	write("trailing.der", append(read("envelope.der"), 0))
	refused("trailing.der", "sender.der", "recipient.pkcs8")
	refused("envelope.der", "sender.der", "other.pkcs8")
	changed := request
	changed.SignerPin = secure.Digest(read("other.der"))
	saveRequest(changed)
	refused("envelope.der", "other.der", "recipient.pkcs8")
	saveRequest(request)
	damaged := bytes.Replace(read("signed.mime"), []byte("AS2 fixture"), []byte("AS2 changed"), 1)
	write("changed-signed.mime", damaged)
	encrypt("changed-signed.mime", "valid-envelope-bad-signature.der", "-aes-256-gcm", "sha256")
	refused("valid-envelope-bad-signature.der", "sender.der", "recipient.pkcs8")
	for _, alternate := range []struct{ scheme, maskHash string }{
		{"-aes-128-gcm", "sha256"}, {"-aes-256-cbc", "sha256"}, {"-aes-256-gcm", "sha1"},
	} {
		encrypt("signed.mime", "unsupported.der", alternate.scheme, alternate.maskHash)
		refused("unsupported.der", "sender.der", "recipient.pkcs8")
	}
	encrypt("signed.mime", "cbc-envelope.der", "-aes-256-cbc", "sha256")
	saveRequest(as2.MessageRequest{Schema: 1, RecipientPin: request.RecipientPin, SignerPin: request.SignerPin,
		EnvelopeProfile: secure.AS2EnvelopeAES256CBC})
	cbc, err := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestAS2CommandProcess$", "--", "as2-message-open"},
		args("cbc-envelope.der", "sender.der", "recipient.pkcs8", "cbc-published.mime")...)...).Output()
	var cbcObserved as2.MessageObservation
	if err != nil || json.Unmarshal(cbc, &cbcObserved) != nil ||
		cbcObserved.Profile != string(secure.AS2EnvelopeAES256CBC) || !bytes.Equal(read("cbc-published.mime"), entity) {
		t.Fatalf("explicit CBC receive did not verify the original signed MIME: %v", err)
	}
	ssl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", "cbc-envelope.der", "-recip", "recipient.pem",
		"-inkey", "recipient.key", "-out", "cbc-peer-opened.mime")
	if !bytes.Equal(read("cbc-peer-opened.mime"), read("signed.mime")) {
		t.Fatal("the independent peer decrypted different CBC plaintext")
	}
	// A valid signed file under AES-256-CBC does not authorize the older RSA
	// PKCS#1 v1.5 key transport observed from one stock OpenAS2 sender profile.
	ssl("cms", "-encrypt", "-binary", "-in", "signed.mime", "-outform", "DER",
		"-out", "cbc-pkcs1.der", "-aes-256-cbc", "-recip", "recipient.pem",
		"-keyopt", "rsa_padding_mode:pkcs1")
	algorithms, err := exec.CommandContext(ctx, "openssl", "cms", "-cmsout", "-print", "-inform", "DER",
		"-in", filepath.Join(dir, "cbc-pkcs1.der")).Output()
	if err != nil || !bytes.Contains(algorithms, []byte("rsaEncryption")) {
		t.Fatal("independent peer did not emit the RSA PKCS#1 v1.5 transport profile")
	}
	ssl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", "cbc-pkcs1.der",
		"-recip", "recipient.pem", "-inkey", "recipient.key", "-out", "cbc-pkcs1-opened.mime")
	if !bytes.Equal(read("cbc-pkcs1-opened.mime"), read("signed.mime")) {
		t.Fatal("independent peer did not recover the exact signed MIME entity")
	}
	refused("cbc-pkcs1.der", "sender.der", "recipient.pkcs8")
	t.Log("independent RSA PKCS#1 v1.5 envelope decrypted the signed MIME; the pinned OAEP profile published nothing")
	ssl("cms", "-encrypt", "-binary", "-stream", "-in", "signed.mime", "-outform", "DER",
		"-out", "cbc-streaming.ber", "-aes-256-cbc", "-recip", "recipient.pem", "-keyopt", "rsa_padding_mode:oaep",
		"-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
	streaming, err := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestAS2CommandProcess$", "--", "as2-message-open"},
		args("cbc-streaming.ber", "sender.der", "recipient.pkcs8", "cbc-streaming-published.mime")...)...).Output()
	if err != nil || json.Unmarshal(streaming, &cbcObserved) != nil || !bytes.Equal(read("cbc-streaming-published.mime"), entity) {
		t.Fatalf("streaming CBC receive did not verify the original signed MIME: %v", err)
	}
	write("cbc-streaming-trailing.ber", append(read("cbc-streaming.ber"), 0))
	refused("cbc-streaming-trailing.ber", "sender.der", "recipient.pkcs8")
	ssl("cms", "-sign", "-binary", "-crlfeol", "-stream", "-in", "source.mime", "-signer", "sender.pem",
		"-inkey", "sender.key", "-md", "sha256", "-outform", "SMIME", "-out", "signed-streaming.mime")
	ssl("cms", "-encrypt", "-binary", "-stream", "-in", "signed-streaming.mime", "-outform", "DER",
		"-out", "cbc-both-streaming.ber", "-aes-256-cbc", "-recip", "recipient.pem", "-keyopt", "rsa_padding_mode:oaep",
		"-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
	streaming, err = exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestAS2CommandProcess$", "--", "as2-message-open"},
		args("cbc-both-streaming.ber", "sender.der", "recipient.pkcs8", "cbc-both-streaming-published.mime")...)...).Output()
	if err != nil || json.Unmarshal(streaming, &cbcObserved) != nil || !bytes.Equal(read("cbc-both-streaming-published.mime"), entity) {
		t.Fatalf("streaming CBC and detached signature did not preserve the original MIME: %v", err)
	}
	changedCBC := read("cbc-envelope.der")
	changedCBC[len(changedCBC)-1] ^= 1
	write("cbc-changed-padding.der", changedCBC)
	refused("cbc-changed-padding.der", "sender.der", "recipient.pkcs8")
	encrypt("changed-signed.mime", "cbc-bad-signature.der", "-aes-256-cbc", "sha256")
	refused("cbc-bad-signature.der", "sender.der", "recipient.pkcs8")
	refused("cbc-envelope.der", "sender.der", "other.pkcs8")
	saveRequest(request)
	refused("cbc-envelope.der", "sender.der", "recipient.pkcs8")
	out := new(bytes.Buffer)
	if err := runAS2Message(ctx, "as2-message-open", args("envelope.der", "sender.der", "recipient.pkcs8", "published.mime"), out); err == nil ||
		out.Len() != 0 || !bytes.Equal(read("published.mime"), entity) {
		t.Fatal("opening a second time overwrote or misreported the protected output")
	}
	t.Log("independent OpenSSL envelope opened as the exact signed MIME entity, with no output for an invalid seal or signer")

	sealArgs := func(recipient, key, destination string) []string {
		return []string{
			"--request-file", filepath.Join(dir, "request.json"), "--message-file", filepath.Join(dir, "source.mime"),
			"--recipient-certificate-file", filepath.Join(dir, recipient), "--signer-key-file", filepath.Join(dir, key),
			"--signer-certificate-file", filepath.Join(dir, "sender.der"), "--output", filepath.Join(dir, destination),
		}
	}
	seal := append([]string{"-test.run=^TestAS2CommandProcess$", "--", "as2-message-seal"},
		sealArgs("recipient.der", "sender.pkcs8", "prepared.der")...)
	preparation, err := exec.CommandContext(ctx, os.Args[0], seal...).Output()
	var prepared as2.MessageObservation
	if err != nil || json.Unmarshal(preparation, &prepared) != nil || prepared.Profile != as2.EncryptedMessageProfile ||
		prepared.EnvelopeSHA != secure.Digest(read("prepared.der")) || prepared.EntitySHA != secure.Digest(entity) ||
		prepared.EntitySize != int64(len(entity)) || prepared.RecipientPin != request.RecipientPin || prepared.SignerPin != request.SignerPin {
		t.Fatalf("native CLI failed to sign and seal the exact MIME entity for the pinned peer: %v", err)
	}
	ssl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", "prepared.der",
		"-recip", "recipient.pem", "-inkey", "recipient.key", "-out", "prepared-signed.mime")
	ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "prepared-signed.mime", "-nointern",
		"-certfile", "sender.pem", "-CAfile", "sender.pem", "-out", "independent-entity.mime")
	info, err = os.Stat(filepath.Join(dir, "prepared.der"))
	if err != nil || info.Mode().Perm() != 0400 || !bytes.Equal(entity, read("independent-entity.mime")) {
		t.Fatal("independent OpenSSL did not recover and verify the exact signed MIME bytes")
	}
	if second := new(bytes.Buffer); runAS2Message(ctx, "as2-message-seal", sealArgs("recipient.der", "sender.pkcs8", "second.der"), second) != nil ||
		bytes.Equal(read("prepared.der"), read("second.der")) {
		t.Fatal("outbound sealing failed to use fresh authenticated encryption")
	}
	out.Reset()
	if err := runAS2Message(ctx, "as2-message-open", args("prepared.der", "sender.der", "recipient.pkcs8", "round-trip.mime"), out); err != nil ||
		!bytes.Equal(read("round-trip.mime"), entity) {
		t.Fatalf("the generated envelope did not survive the native receiver profile: %v", err)
	}
	refuseSeal := func(recipient, key, destination string) {
		t.Helper()
		output := new(bytes.Buffer)
		if err := runAS2Message(ctx, "as2-message-seal", sealArgs(recipient, key, destination), output); err == nil || output.Len() != 0 {
			t.Fatal("a refused seal produced a verified result")
		}
	}
	refuseSeal("recipient.der", "sender.pkcs8", "prepared.der")
	if secure.Digest(read("prepared.der")) != prepared.EnvelopeSHA {
		t.Fatal("an output collision changed the original prepared artifact")
	}
	refuseSeal("recipient.der", "other.pkcs8", "refused-seal.der")
	changed = request
	changed.RecipientPin = request.SignerPin
	saveRequest(changed)
	refuseSeal("sender.der", "sender.pkcs8", "refused-seal.der")
	if _, err := os.Lstat(filepath.Join(dir, "refused-seal.der")); !os.IsNotExist(err) {
		t.Fatal("a wrong signing key or recipient role wrote an outbound artifact")
	}
	t.Log("independent OpenSSL decrypted and verified the native outbound envelope and matched the original binary entity")
}

func generateAS2PeerCertificate(ssl func(...string), name, usage string) {
	ssl("req", "-new", "-newkey", "rsa:3072", "-noenc", "-x509", "-sha256", "-days", "1",
		"-subj", "/CN=freightctl-AS2-"+name, "-addext", "basicConstraints=critical,CA:FALSE",
		"-addext", "keyUsage=critical,"+usage, "-addext", "extendedKeyUsage=emailProtection",
		"-keyout", name+".key", "-out", name+".pem")
	ssl("x509", "-in", name+".pem", "-outform", "DER", "-out", name+".der")
	ssl("pkcs8", "-topk8", "-nocrypt", "-in", name+".key", "-outform", "DER", "-out", name+".pkcs8")
}
