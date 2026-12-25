package crypto

import "testing"

func TestNotificationSignatureIsHMACOverTimestampAndBody(t *testing.T) {
	// Fixed vector computed independently with Python:
	// hmac.new(b"k"*32, b"1700000000.{}", hashlib.sha256).hexdigest()
	got := NotificationSignature([]byte("kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"), 1700000000, []byte("{}"))
	if got != "t=1700000000,v1="+wantNotificationMAC {
		t.Fatalf("signature %s", got)
	}
	if NotificationSignature([]byte("kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"), 1700000001, []byte("{}")) == got {
		t.Fatal("timestamp not bound")
	}
}

func TestNotificationEndpointValidation(t *testing.T) {
	ok := NotificationEndpoint{Address: "127.0.0.1:8443", ServerName: "notify.test", Path: "/hooks/files",
		CAReference: "/etc/freightctl/ca.pem", CASHA256: Digest([]byte("ca")), SecretReference: "/etc/freightctl/hook.secret", SecretSHA256: Digest([]byte("s"))}
	if !ValidNotificationEndpoint(ok) {
		t.Fatal("valid endpoint refused")
	}
	for _, mutate := range []func(*NotificationEndpoint){
		func(e *NotificationEndpoint) { e.Address = "notify.test." + ":8443" },
		func(e *NotificationEndpoint) { e.Path = "hooks" },
		func(e *NotificationEndpoint) { e.Path = "/a b" },
		func(e *NotificationEndpoint) { e.CAReference = "ca.pem" },
		func(e *NotificationEndpoint) { e.SecretReference = "/etc/../secret" },
		func(e *NotificationEndpoint) { e.SecretSHA256 = "x" },
		func(e *NotificationEndpoint) { e.ServerName = "" },
	} {
		e := ok
		mutate(&e)
		if ValidNotificationEndpoint(e) {
			t.Fatalf("invalid endpoint accepted: %+v", e)
		}
	}
}

const wantNotificationMAC = "0b3b35525c10b3757ffa78df69037021fc3168d8390a51a4fcb4a8d56a25b557"
