package crypto

import (
	"encoding/hex"
	"testing"
)

// RFC 2865 section 7.1: user "nemo", password "arctangent", secret
// "xyzzy5461".
func TestRADIUSHidePasswordRFC2865Vector(t *testing.T) {
	authenticator, _ := hex.DecodeString("0f403f9473978057bd83d5cb98f4227a")
	hidden, err := RADIUSHidePassword([]byte("xyzzy5461"), authenticator, []byte("arctangent"))
	if err != nil || hex.EncodeToString(hidden) != "0dbe708d93d413ce3196e43f782a0aee" {
		t.Fatal(hex.EncodeToString(hidden), err)
	}
	long := make([]byte, 129)
	if _, err = RADIUSHidePassword([]byte("s"), authenticator, long); err == nil {
		t.Fatal("over 128 bytes")
	}
	if _, err = RADIUSHidePassword([]byte("s"), authenticator, nil); err == nil {
		t.Fatal("empty password")
	}
}
