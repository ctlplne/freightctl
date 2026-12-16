package crypto

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AS4DefaultMPC is the ebMS 3.0 default message partition channel.
const AS4DefaultMPC = as4DefaultMPC

// SignAS4PullRequest signs a PullRequest signal for one message partition
// channel with freightctl's own AS4 key. The partner's MSH authorises the
// pull by this signature: only the holder of the pinned key can collect
// what waits on the channel.
func SignAS4PullRequest(messageID, timestamp, mpc string, certificate, pkcs8 []byte, pin string, now time.Time) ([]byte, error) {
	if !as4CID.MatchString(messageID) || !as4Time.MatchString(timestamp) || !as4Token.MatchString(mpc) {
		return nil, ErrAS4Message
	}
	private, _, err := as4SigningKey(certificate, pkcs8, pin, now)
	if err != nil {
		return nil, err
	}
	unsigned := `<S12:Envelope xmlns:S12="` + as4SOAP + `" xmlns:eb="` + as4EB + `">` +
		`<S12:Header>` + as4SecurityHeader(certificate) +
		`<eb:Messaging xmlns:wsu="` + as4WSU + `" S12:mustUnderstand="true" wsu:Id="` + as4MessagingID + `">` +
		`<eb:SignalMessage><eb:MessageInfo><eb:Timestamp>` + timestamp + `</eb:Timestamp><eb:MessageId>` + messageID + `</eb:MessageId></eb:MessageInfo>` +
		`<eb:PullRequest mpc="` + as4Escape(mpc) + `"/></eb:SignalMessage></eb:Messaging></S12:Header>` +
		`<S12:Body xmlns:wsu="` + as4WSU + `" wsu:Id="` + as4BodyID + `"/></S12:Envelope>`
	envelope, _, err := as4SignEnvelope(unsigned, private, nil)
	return envelope, err
}

// AS4PullAnswer is what the partner's MSH answered a PullRequest with:
// nothing waiting (Empty), another ebMS error (Codes), or one user message
// whose multipart body is read through Message. Close releases the
// connection.
type AS4PullAnswer struct {
	Empty         bool
	Codes         []string
	Message       *AS4Request
	ContentType   string
	ContentLength int64
	closer        io.Closer
	transport     *http.Transport
}

func (a *AS4PullAnswer) Close() {
	if a == nil {
		return
	}
	if a.closer != nil {
		a.closer.Close()
	}
	if a.transport != nil {
		a.transport.CloseIdleConnections()
	}
}

func as4PinnedPost(ctx context.Context, d AS4Destination, envelope []byte) (*http.Response, *http.Transport, error) {
	if !d.Valid() || len(envelope) == 0 || len(envelope) > MaxAS4Inbound {
		return nil, nil, ErrAS4HTTPS
	}
	transport, err := newAS2Transport(d.Address, d.ServerName, d.CAFile, d.CASHA256)
	if err != nil {
		return nil, nil, ErrAS4Trust
	}
	target := url.URL{Scheme: "https", Host: d.Address, Path: d.Path}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(envelope))
	if err != nil {
		transport.CloseIdleConnections()
		return nil, nil, ErrAS4HTTPS
	}
	_, port, _ := net.SplitHostPort(d.Address)
	req.Host, req.ContentLength = net.JoinHostPort(d.ServerName, port), int64(len(envelope))
	req.Header.Set("Content-Type", "application/soap+xml; charset=UTF-8")
	setTraceparent(ctx, req)
	response, err := transport.RoundTrip(req)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, nil, ErrAS4HTTPS
	}
	return response, transport, nil
}

// PostAS4PullRequest sends one signed PullRequest over pinned TLS and
// classifies the answer. A user message is opened as a stream bounded by
// limit; its signature, channel and attachment digest are not yet checked.
func PostAS4PullRequest(ctx context.Context, d AS4Destination, pullID string, envelope []byte, limit int64) (*AS4PullAnswer, error) {
	response, transport, err := as4PinnedPost(ctx, d, envelope)
	if err != nil {
		return nil, err
	}
	answer := &AS4PullAnswer{closer: response.Body, transport: transport}
	types := response.Header.Values("Content-Type")
	if len(types) != 1 || len(types[0]) > 4<<10 || len(response.Header.Values("Content-Encoding")) != 0 ||
		(response.StatusCode != http.StatusOK && response.StatusCode != http.StatusInternalServerError) {
		answer.Close()
		return nil, fmt.Errorf("%w: HTTP %d, %d content types", ErrAS4HTTPS, response.StatusCode, len(types))
	}
	media, _, err := mime.ParseMediaType(types[0])
	if err != nil {
		answer.Close()
		return nil, ErrAS4HTTPS
	}
	if media == "multipart/related" && response.StatusCode == http.StatusOK {
		if response.ContentLength > limit {
			answer.Close()
			return nil, ErrAS4Message
		}
		request, err := OpenAS4Request(types[0], io.LimitReader(response.Body, limit))
		if err != nil {
			answer.Close()
			return nil, ErrAS4Message
		}
		answer.Message, answer.ContentType, answer.ContentLength = request, types[0], response.ContentLength
		return answer, nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxAS4Response+1))
	answer.Close()
	if err != nil || len(body) > MaxAS4Response {
		return nil, ErrAS4HTTPS
	}
	signal, err := AS4ResponseEnvelope(types[0], body)
	if err != nil {
		return nil, ErrAS4Message
	}
	// An empty-channel warning or a refusal of the pull may name the pull
	// or nothing; either way it is an error answer, never a message.
	codes, ok := as4AnyError(signal)
	if !ok {
		// A SOAP Fault (for example a WS-Security failure on the pull's own
		// signature) is a refusal of the pull too.
		codes, ok = as4SOAPFault(signal)
	}
	if !ok {
		return nil, fmt.Errorf("%w: %d-byte %s answer is neither a user message nor an ebMS error", ErrAS4Message, len(body), types[0])
	}
	for _, c := range codes {
		if c == "EBMS:0006" {
			return &AS4PullAnswer{Empty: true, Codes: codes}, nil
		}
	}
	return &AS4PullAnswer{Codes: codes}, nil
}

// PostAS4Signal delivers a receipt or error signal for a pulled message to
// the partner's MSH over pinned TLS (the ebMS callback reply pattern). Any
// 2xx answer that is not itself an ebMS error is acceptance of delivery of
// the signal; an error answer is *AS4ErrorSignal; anything else is
// ErrAS4HTTPS and the signal's fate is unknown.
func PostAS4Signal(ctx context.Context, d AS4Destination, envelope []byte) error {
	response, transport, err := as4PinnedPost(ctx, d, envelope)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxAS4Response+1))
	if err != nil || len(body) > MaxAS4Response || response.StatusCode/100 != 2 && response.StatusCode != http.StatusInternalServerError {
		return ErrAS4HTTPS
	}
	// Any ebMS error in the answer is a refusal, whatever it names: an MSH
	// that refused our signal may not echo its id.
	if len(bytes.TrimSpace(body)) > 0 {
		signal, err := AS4ResponseEnvelope(response.Header.Get("Content-Type"), body)
		if err != nil {
			return ErrAS4HTTPS
		}
		if codes, ok := as4AnyError(signal); ok {
			return &AS4ErrorSignal{Codes: codes}
		}
	}
	if response.StatusCode/100 != 2 {
		return ErrAS4HTTPS
	}
	return nil
}

// as4AnyError returns the codes of an ebMS Error signal, whatever message
// it refers to.
func as4AnyError(envelope []byte) ([]string, bool) {
	doc, err := as4Parse(envelope)
	if err != nil {
		return nil, false
	}
	signal := as4Only(as4Only(as4Only(doc.Root(), as4SOAP, "Header"), as4EB, "Messaging"), as4EB, "SignalMessage")
	if !as4HasError(signal) {
		return nil, false
	}
	return as4ErrorCodes(signal), true
}

// as4SOAPFault reports a SOAP 1.2 Fault as one code, "SOAP:" followed by its
// Code/Value and, when present, its first Subcode/Value (local names only,
// so no partner-chosen prefix or text leaks into records).
func as4SOAPFault(envelope []byte) ([]string, bool) {
	doc, err := as4Parse(envelope)
	if err != nil {
		return nil, false
	}
	fault := as4Only(as4Only(doc.Root(), as4SOAP, "Body"), as4SOAP, "Fault")
	if fault == nil {
		return nil, false
	}
	code := as4Only(fault, as4SOAP, "Code")
	local := func(v string) string {
		if i := strings.LastIndex(v, ":"); i >= 0 {
			v = v[i+1:]
		}
		if !as4Token.MatchString(v) || len(v) > 64 {
			return "unknown"
		}
		return v
	}
	value := "SOAP:" + local(as4Text(as4Only(code, as4SOAP, "Value")))
	if sub := as4Only(as4Only(code, as4SOAP, "Subcode"), as4SOAP, "Value"); sub != nil {
		value += ":" + local(as4Text(sub))
	}
	return []string{value}, true
}
