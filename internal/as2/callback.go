package as2

import (
	"net/http"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

const CallbackPath = secure.AS2ReceiptPath

type CallbackHeaders struct {
	From, To, MessageID, Date, ContentType, Version string
	MIMEVersion, TransferEncoding, ContentEncoding  string
}

// ReadCallbackHeaders selects a bounded detached MDN over HTTPS. These
// headers bind replays; only the signed report authenticates the receipt.
func ReadCallbackHeaders(headers http.Header) (CallbackHeaders, error) {
	var h CallbackHeaders
	fields := []struct {
		name     string
		value    *string
		max      int
		required bool
	}{
		{"AS2-From", &h.From, 128, true}, {"AS2-To", &h.To, 128, true},
		{"Message-ID", &h.MessageID, 255, true}, {"Date", &h.Date, 29, true},
		{"Content-Type", &h.ContentType, 512, true}, {"AS2-Version", &h.Version, 3, false},
		{"MIME-Version", &h.MIMEVersion, 8, false}, {"Content-Transfer-Encoding", &h.TransferEncoding, 32, false},
		{"Content-Encoding", &h.ContentEncoding, 32, false},
	}
	for _, item := range fields {
		values := headers.Values(item.name)
		if len(values) == 0 && !item.required {
			continue
		}
		if len(values) != 1 || !printedHeader(values[0], item.max) {
			return CallbackHeaders{}, ErrReceiveProfile
		}
		*item.value = values[0]
	}
	date, err := time.Parse(http.TimeFormat, h.Date)
	_, idOK := MessageIDIdentity(h.MessageID)
	if err != nil || date.Format(http.TimeFormat) != h.Date || !idOK ||
		!ValidParty(h.From) || !ValidParty(h.To) || h.From == h.To ||
		(h.Version != "" && !versionPattern.MatchString(h.Version)) || (h.MIMEVersion != "" && h.MIMEVersion != "1.0") ||
		(h.TransferEncoding != "" && !strings.EqualFold(h.TransferEncoding, "binary")) ||
		(h.ContentEncoding != "" && !strings.EqualFold(h.ContentEncoding, "identity")) ||
		len(headers.Values("Receipt-Delivery-Option")) != 0 || len(headers.Values("Content-Range")) != 0 {
		return CallbackHeaders{}, ErrReceiveProfile
	}
	return h, nil
}
