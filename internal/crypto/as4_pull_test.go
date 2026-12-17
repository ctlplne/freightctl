package crypto

import (
	"strings"
	"testing"
	"time"
)

// Holodeck B2B 8.1.1's answer to a PullRequest signed by a key it does not
// authorise for the channel: two errors in one signal.
const holodeckPullRefusal = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://www.w3.org/2003/05/soap-envelope" xmlns:eb3="http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/"><soapenv:Header><eb3:Messaging xmlns:mustUnderstand="http://www.w3.org/2003/05/soap-envelope" mustUnderstand:mustUnderstand="true"><eb3:SignalMessage><eb3:MessageInfo><eb3:Timestamp>2026-12-16T07:23:03.444Z</eb3:Timestamp><eb3:MessageId>3ab7c175@e76a6acfeb6c</eb3:MessageId><eb3:RefToMessageId>pull-1@freightctl.invalid</eb3:RefToMessageId></eb3:MessageInfo><eb3:Error errorCode="EBMS:0101" severity="failure" origin="security" category="Processing" refToMessageInError="pull-1@freightctl.invalid" shortDescription="FailedAuthentication"><eb3:ErrorDetail>Authentication of message unit failed!</eb3:ErrorDetail></eb3:Error><eb3:Error errorCode="EBMS:0010" severity="failure" origin="ebms" category="Processing" refToMessageInError="pull-1@freightctl.invalid" shortDescription="ProcessingModeMismatch"><eb3:ErrorDetail>Can not process pull request because no P-Mode was found!</eb3:ErrorDetail></eb3:Error></eb3:SignalMessage></eb3:Messaging></soapenv:Header><soapenv:Body/></soapenv:Envelope>`

func TestAS4ErrorSignalsWithSeveralErrorsAreErrors(t *testing.T) {
	raw := []byte(holodeckPullRefusal)
	if codes, ok := as4AnyError(raw); !ok || strings.Join(codes, ",") != "EBMS:0101,EBMS:0010" {
		t.Fatalf("any: %v %v", codes, ok)
	}
	if codes, ok := as4UnsignedError(raw, "pull-1@freightctl.invalid"); !ok || len(codes) != 2 {
		t.Fatalf("named: %v %v", codes, ok)
	}
	if _, ok := as4UnsignedError(raw, "other@freightctl.invalid"); ok {
		t.Fatal("an error naming another message must not match")
	}
	fault := `<S12:Envelope xmlns:S12="http://www.w3.org/2003/05/soap-envelope"><S12:Body><S12:Fault><S12:Code><S12:Value>S12:Sender</S12:Value><S12:Subcode><S12:Value>wsse:FailedCheck</S12:Value></S12:Subcode></S12:Code><S12:Reason><S12:Text xml:lang="en">x</S12:Text></S12:Reason></S12:Fault></S12:Body></S12:Envelope>`
	if codes, ok := as4SOAPFault([]byte(fault)); !ok || codes[0] != "SOAP:Sender:FailedCheck" {
		t.Fatalf("fault: %v %v", codes, ok)
	}
}

func TestAS4PullRequestIsSignedOverItsSignalAndBody(t *testing.T) {
	id := newAS4Identity(t, "puller")
	cert, key, now := id.cert, id.pkcs8, as4TestNow
	envelope, err := SignAS4PullRequest("pull-1@freightctl.invalid", now.UTC().Format("2006-01-02T15:04:05.000Z"), "urn:freightctl:mpc:acme", cert, key, id.pin, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	_, public, _ := as4SigningCertificate(cert, id.pin, now)
	doc, refs, err := verifyAS4Signature(envelope, public, nil)
	if err != nil || len(refs) != 2 {
		t.Fatalf("signature: %v %d", err, len(refs))
	}
	pull := as4Only(as4Only(as4Only(as4Only(doc.Root(), as4SOAP, "Header"), as4EB, "Messaging"), as4EB, "SignalMessage"), as4EB, "PullRequest")
	if pull == nil || pull.SelectAttrValue("mpc", "") != "urn:freightctl:mpc:acme" {
		t.Fatal("the signed signal must name the channel")
	}
	for _, bad := range []string{"", "a b", "<x>"} {
		if _, err := SignAS4PullRequest("pull-1@freightctl.invalid", now.UTC().Format("2006-01-02T15:04:05.000Z"), bad, cert, key, id.pin, nil, now); err == nil {
			t.Fatalf("channel %q accepted", bad)
		}
	}
}

func TestAS4PullRequestVerifiesOnlyForThePinnedPullerAndItsChannel(t *testing.T) {
	puller, stranger := newAS4Identity(t, "puller"), newAS4Identity(t, "stranger")
	stamp := as4TestNow.Format("2006-01-02T15:04:05.000Z")
	signed, err := SignAS4PullRequest("pull-2@freightctl.invalid", stamp, "urn:partner:mpc:out", puller.cert, puller.pkcs8, puller.pin, nil, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyAS4PullRequest(signed, puller.cert, puller.pin, as4TestNow)
	if err != nil || got.MPC != "urn:partner:mpc:out" || got.MessageID != "pull-2@freightctl.invalid" {
		t.Fatalf("verify: %+v %v", got, err)
	}
	if _, err = VerifyAS4PullRequest(signed, stranger.cert, stranger.pin, as4TestNow); err == nil {
		t.Fatal("a pull signed by another key verified")
	}
	tampered := []byte(strings.Replace(string(signed), `mpc="urn:partner:mpc:out"`, `mpc="urn:partner:mpc:other"`, 1))
	if _, err = VerifyAS4PullRequest(tampered, puller.cert, puller.pin, as4TestNow); err == nil {
		t.Fatal("a pull with a changed channel verified")
	}
	empty, err := AS4ErrorEnvelope("e-1@freightctl.invalid", stamp, "pull-2@freightctl.invalid", "EBMS:0006", "EmptyMessagePartitionChannel")
	if err != nil || !strings.Contains(string(empty), `severity="warning"`) {
		t.Fatalf("empty channel warning: %v %s", err, empty)
	}
}

func TestAS4PullUsernameTokenProvesTheSharedPasswordOnce(t *testing.T) {
	puller := newAS4Identity(t, "puller")
	stamp := as4TestNow.Format("2006-01-02T15:04:05.000Z")
	password := []byte("correct horse battery staple")
	token := &AS4UsernameToken{Username: "PartnerC", Password: password}
	signed, err := SignAS4PullRequest("pull-3@freightctl.invalid", stamp, "urn:partner:mpc:out", puller.cert, puller.pkcs8, puller.pin, token, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(signed), string(password)) || !strings.Contains(string(signed), `S12:role="ebms"`) {
		t.Fatal("the password travelled in clear or the token is not in the ebms-role header")
	}
	// The signature still verifies with the token's header present.
	if got, err := VerifyAS4PullRequest(signed, puller.cert, puller.pin, as4TestNow); err != nil || got.MPC != "urn:partner:mpc:out" {
		t.Fatalf("verify signed pull with a token: %+v %v", got, err)
	}
	nonce, err := VerifyAS4PullUsernameToken(signed, "PartnerC", password, as4TestNow.Add(time.Minute))
	if err != nil || nonce == "" {
		t.Fatalf("token: %q %v", nonce, err)
	}
	refusals := map[string]func() error{
		"wrong password": func() error {
			_, err := VerifyAS4PullUsernameToken(signed, "PartnerC", []byte("wrong"), as4TestNow)
			return err
		},
		"wrong username": func() error {
			_, err := VerifyAS4PullUsernameToken(signed, "PartnerD", password, as4TestNow)
			return err
		},
		"too old": func() error {
			_, err := VerifyAS4PullUsernameToken(signed, "PartnerC", password, as4TestNow.Add(AS4UsernameTokenWindow+time.Second))
			return err
		},
		"from the future": func() error {
			_, err := VerifyAS4PullUsernameToken(signed, "PartnerC", password, as4TestNow.Add(-AS4UsernameTokenSkew-time.Second))
			return err
		},
		"password in clear": func() error {
			_, err := VerifyAS4PullUsernameToken([]byte(strings.Replace(string(signed), "#PasswordDigest", "#PasswordText", 1)), "PartnerC", password, as4TestNow)
			return err
		},
		"no token": func() error {
			plain, err := SignAS4PullRequest("pull-4@freightctl.invalid", stamp, "urn:partner:mpc:out", puller.cert, puller.pkcs8, puller.pin, nil, as4TestNow)
			if err != nil {
				return nil
			}
			_, err = VerifyAS4PullUsernameToken(plain, "PartnerC", password, as4TestNow)
			return err
		},
	}
	for name, check := range refusals {
		if check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A second default-role Security header is never accepted.
	doubled := strings.Replace(string(signed), `S12:role="ebms" `, ``, 1)
	if _, err = VerifyAS4PullRequest([]byte(doubled), puller.cert, puller.pin, as4TestNow); err == nil {
		t.Fatal("a pull with two default Security headers verified")
	}
	if _, err = SignAS4PullRequest("pull-5@freightctl.invalid", stamp, "urn:partner:mpc:out", puller.cert, puller.pkcs8, puller.pin, &AS4UsernameToken{Username: "a<b", Password: password}, as4TestNow); err == nil {
		t.Fatal("a username with markup was accepted")
	}
}
