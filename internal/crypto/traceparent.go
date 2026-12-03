package crypto

import (
	"context"
	"net/http"
)

// Outbound requests carry a W3C traceparent so a receiver's logs can be
// matched with freightctl's own. ELI5: it is the tracking number written on
// the outside of the parcel; it says which journey this is, never who sent it
// or what is inside, and a receiver cannot use it to do anything.
//
// The value travels in the context because the HTTP builders live inside
// this boundary while spans are started by callers. Only the exact
// version-00 shape is ever sent; anything else is dropped, so a malformed or
// hostile value can never become a header injection.
type traceparentKey struct{}

// WithTraceparent returns a context whose outbound HTTP calls send header.
func WithTraceparent(ctx context.Context, header string) context.Context {
	if !validTraceparent(header) {
		return ctx
	}
	return context.WithValue(ctx, traceparentKey{}, header)
}

// TraceparentFrom returns the header outbound calls made with ctx will send,
// or "" when they send none.
func TraceparentFrom(ctx context.Context) string {
	if header, ok := ctx.Value(traceparentKey{}).(string); ok && validTraceparent(header) {
		return header
	}
	return ""
}

func setTraceparent(ctx context.Context, req *http.Request) {
	if header := TraceparentFrom(ctx); header != "" {
		req.Header.Set("traceparent", header)
	}
}

func validTraceparent(h string) bool {
	if len(h) != 55 || h[:3] != "00-" || h[35] != '-' || h[52] != '-' || (h[53:] != "00" && h[53:] != "01") {
		return false
	}
	nonZero := func(s string) bool {
		zero := true
		for i := 0; i < len(s); i++ {
			c := s[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
			zero = zero && c == '0'
		}
		return !zero
	}
	return nonZero(h[3:35]) && nonZero(h[36:52])
}
