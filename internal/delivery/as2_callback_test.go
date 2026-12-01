package delivery

import (
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestAS2CallbackRequestHashDatesAndLegacy(t *testing.T) {
	h := as2.CallbackHeaders{From: "peer", To: "freightctl", MessageID: "<receipt@peer>",
		Date: "Tue, 01 Dec 2026 10:00:00 GMT", ContentType: "multipart/signed; boundary=receipt"}
	capture := strings.Repeat("a", 64)
	legacy, err := as2CallbackRequestHash(h, capture, true)
	const oldJSON = `{"Schema":1,"Headers":{"From":"peer","To":"freightctl","MessageID":"\u003creceipt@peer\u003e","Date":"Tue, 01 Dec 2026 10:00:00 GMT","ContentType":"multipart/signed; boundary=receipt","Version":"","MIMEVersion":"","TransferEncoding":"","ContentEncoding":""},"Capture":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
	if err != nil || legacy != secure.Digest([]byte(oldJSON)) {
		t.Fatal("existing callback capture hash changed")
	}
	selected, err := as2CallbackRequestHash(h, capture, false)
	if err != nil || selected == legacy {
		t.Fatal("new callback profile did not separate its hash from installed records")
	}
	changedDate := h
	changedDate.Date = "Tue, 01 Dec 2026 10:01:00 GMT"
	otherDate, err := as2CallbackRequestHash(changedDate, capture, false)
	if err != nil || otherDate != selected {
		t.Fatal("unsigned HTTP Date changed the identity of an identical signed receipt")
	}
	changedID := h
	changedID.MessageID = "<other@peer>"
	otherID, err := as2CallbackRequestHash(changedID, capture, false)
	if err != nil || otherID == selected {
		t.Fatal("a changed receipt Message-ID replayed the original receipt")
	}
	otherBody, err := as2CallbackRequestHash(h, strings.Repeat("b", 64), false)
	if err != nil || otherBody == selected {
		t.Fatal("changed signed receipt bytes replayed the original capture")
	}
}
