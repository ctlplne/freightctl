package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// ICAPService pins one ICAP (RFC 3507) antivirus service. Think of it as the
// exact counter, clerk badge and form the scan is handed to: the IP address
// (no DNS lookup at scan time), the TLS name its certificate must carry, and
// the service path with any arguments the operator chose.
type ICAPService struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
	Service    string `json:"service"`
}

// An ISTag is the service's own label for its current engine and signature
// state, a quoted string of at most 32 characters (RFC 3507 section 4.7).
var icapTagPattern = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]{1,32}$`)
var icapNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
var icapServicePattern = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,511}$`)

const icapHeaderLimit = 16 << 10

func validateICAP(d Definition, now time.Time) error {
	if now.IsZero() || d.Schema != 1 || d.Kind != ICAPBackend || d.ICAP == nil || d.Socket != "" {
		return ErrInput
	}
	s := d.ICAP
	address, err := netip.ParseAddrPort(s.Address)
	if err != nil || address.Port() == 0 || address.Addr().Zone() != "" || address.String() != s.Address || address.Addr().IsUnspecified() || address.Addr().IsMulticast() {
		return ErrInput
	}
	if len(s.ServerName) > 253 || !icapNamePattern.MatchString(s.ServerName) || !icapServicePattern.MatchString(s.Service) {
		return ErrInput
	}
	if !icapTagPattern.MatchString(d.ExpectedVersion) || !filepath.IsAbs(d.Configuration) || filepath.Clean(d.Configuration) != d.Configuration || len(d.Configuration) > 4096 || strings.ContainsAny(d.Configuration, "\x00\r\n") || !hashPattern.MatchString(d.ConfigurationSHA256) {
		return ErrInput
	}
	if !d.ValidUntil.After(now) || d.ValidUntil.After(now.Add(72*time.Hour)) || d.MaxBytes < 1 || d.MaxBytes > 1<<30 || d.TimeoutSeconds < 1 || d.TimeoutSeconds > 60 || d.MaxResultAgeSeconds < 60 || d.MaxResultAgeSeconds > 3600 {
		return ErrInput
	}
	return nil
}

// icapTrust reads the protected, hash-pinned CA file. Only certificates may
// be in it: it is the list of who may speak for the scanner.
func icapTrust(ctx context.Context, d Definition) (*secure.Secret, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	secret, err := secure.ReadSecret(d.Configuration, 32<<10)
	if err != nil {
		return nil, ErrUnavailable
	}
	if secure.Digest(secret.Bytes) != d.ConfigurationSHA256 {
		secret.Close()
		return nil, ErrUnavailable
	}
	if !secure.CertificatesOnlyPEM(secret.Bytes) {
		secret.Close()
		return nil, ErrInput
	}
	return secret, nil
}

// The canary is the industry-standard harmless EICAR test file. It is kept
// masked so the freightctl binary never carries the contiguous test string
// that endpoint antivirus would quarantine.
var maskedCanary = []byte{0x12, 0x7f, 0x05, 0x6b, 0x1a, 0x6f, 0x0a, 0x0b, 0x1a, 0x11, 0x7e, 0x16, 0x1a, 0x10, 0x12, 0x7f, 0x7e, 0x62, 0x1a, 0x14, 0x63, 0x7d, 0x09, 0x09, 0x63, 0x7d, 0x37, 0x6e, 0x0f, 0x03, 0x09, 0x0b, 0x18, 0x67, 0x19, 0x1e, 0x0b, 0x04, 0x0e, 0x0b, 0x18, 0x0e, 0x67, 0x0b, 0x04, 0x1e, 0x03, 0x1c, 0x03, 0x18, 0x1f, 0x19, 0x67, 0x1e, 0x0f, 0x19, 0x1e, 0x67, 0x0c, 0x03, 0x06, 0x0f, 0x6b, 0x6e, 0x02, 0x61, 0x02, 0x60}

func canary() []byte {
	out := make([]byte, len(maskedCanary))
	for i, b := range maskedCanary {
		out[i] = b ^ 0x4a
	}
	return out
}

type icapReply struct {
	status  int
	headers map[string]string
	raw     []byte
}

// readICAPReply reads one bounded ICAP status line and header block.
// Folded continuation lines (leading space or tab) join the header above.
func readICAPReply(reader *bufio.Reader) (*icapReply, error) {
	var raw bytes.Buffer
	line := func() (string, error) {
		var b []byte
		for {
			part, more, err := reader.ReadLine()
			if err != nil {
				return "", err
			}
			b = append(b, part...)
			if raw.Len()+len(b) > icapHeaderLimit {
				return "", ErrProtocol
			}
			if !more {
				break
			}
		}
		raw.Write(b)
		raw.WriteString("\n")
		for _, c := range b {
			if (c < 32 && c != '\t') || c > 126 {
				return "", ErrProtocol
			}
		}
		return string(b), nil
	}
	status, err := line()
	if err != nil {
		return nil, err
	}
	fields := strings.SplitN(status, " ", 3)
	if len(fields) < 2 || fields[0] != "ICAP/1.0" || len(fields[1]) != 3 {
		return nil, ErrProtocol
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 100 || code > 599 {
		return nil, ErrProtocol
	}
	reply := &icapReply{status: code, headers: map[string]string{}}
	last := ""
	for {
		h, err := line()
		if err != nil {
			return nil, ErrProtocol
		}
		if h == "" {
			break
		}
		if h[0] == ' ' || h[0] == '\t' {
			if last == "" {
				return nil, ErrProtocol
			}
			reply.headers[last] += " " + strings.TrimSpace(h)
			continue
		}
		name, value, ok := strings.Cut(h, ":")
		name = strings.ToLower(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return nil, ErrProtocol
		}
		if _, seen := reply.headers[name]; seen {
			return nil, ErrProtocol
		}
		reply.headers[name] = strings.TrimSpace(value)
		last = name
	}
	reply.raw = raw.Bytes()
	return reply, nil
}

// icapExchange sends one RESPMOD with the whole body (no preview, so the
// service cannot decide from a sample) and reads the verdict headers. The
// body goes out while the reply is read, so an early answer cannot deadlock;
// an answer before the final chunk is never accepted.
func icapExchange(ctx context.Context, d Definition, trust []byte, source io.Reader, size int64, digest string, check func() error) (*icapReply, int64, string, error) {
	connection, err := secure.DialICAPS(ctx, d.ICAP.Address, d.ICAP.ServerName, trust)
	if err != nil {
		return nil, 0, "", ErrUnavailable
	}
	defer connection.Close()
	deadline, _ := ctx.Deadline()
	if err = connection.SetDeadline(deadline); err != nil {
		return nil, 0, "", ErrUnavailable
	}
	stop, closed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(closed)
		select {
		case <-ctx.Done():
			_ = connection.Close()
		case <-stop:
		}
	}()
	defer func() { close(stop); <-closed }()
	http := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", size)
	head := fmt.Sprintf("RESPMOD icap://%s%s ICAP/1.0\r\nHost: %s\r\nAllow: 204\r\nConnection: close\r\nEncapsulated: res-hdr=0, res-body=%d\r\n\r\n%s", d.ICAP.ServerName, d.ICAP.Service, d.ICAP.ServerName, len(http), http)
	type written struct {
		count  int64
		digest string
		err    error
	}
	done := make(chan written, 1)
	var finalReady atomic.Bool
	go func() {
		h := secure.NewDigest()
		buffer := make([]byte, 32<<10)
		defer secure.Clear(buffer)
		fail := func(err error) { done <- written{err: err}; _ = connection.Close() }
		if err := write(connection, []byte(head)); err != nil {
			fail(ErrUnavailable)
			return
		}
		var total int64
		for total < size {
			if err := ctx.Err(); err != nil {
				fail(err)
				return
			}
			if err := check(); err != nil {
				fail(err)
				return
			}
			n, err := io.ReadFull(source, buffer[:min(int64(len(buffer)), size-total)])
			if err != nil {
				fail(ErrSource)
				return
			}
			if err = write(connection, []byte(strconv.FormatInt(int64(n), 16)+"\r\n")); err == nil {
				if err = write(connection, buffer[:n]); err == nil {
					err = write(connection, []byte("\r\n"))
				}
			}
			if err != nil {
				fail(ErrUnavailable)
				return
			}
			h.Write(buffer[:n])
			total += int64(n)
		}
		var tail [1]byte
		n, err := source.Read(tail[:])
		sum := hex.EncodeToString(h.Sum(nil))
		if n != 0 || err != io.EOF || sum != digest {
			fail(ErrSource)
			return
		}
		finalReady.Store(true)
		if err = write(connection, []byte("0\r\n\r\n")); err != nil {
			fail(ErrUnavailable)
			return
		}
		done <- written{count: total, digest: sum}
	}()
	reply, readErr := readICAPReply(bufio.NewReaderSize(connection, 4096))
	if readErr != nil || !finalReady.Load() {
		_ = connection.Close()
	}
	sent := <-done
	if sent.err != nil {
		return nil, 0, "", sent.err
	}
	if !finalReady.Load() {
		return nil, 0, "", ErrUnavailable
	}
	if readErr != nil {
		if readErr == ErrProtocol {
			return nil, 0, "", ErrProtocol
		}
		return nil, 0, "", ErrUnavailable
	}
	return reply, sent.count, sent.digest, nil
}

// icapVerdict turns reply headers into clean/detected/blocked. Only the
// pinned ISTag counts: a different engine or signature state is not this
// profile. A 204 is clean only with no infection or violation header.
func icapVerdict(d Definition, reply *icapReply) (verdict, detection string, err error) {
	if reply.status >= 500 {
		return "", "", ErrUnavailable
	}
	if reply.status != 200 && reply.status != 204 {
		return "", "", ErrProtocol
	}
	if reply.headers["istag"] != `"`+d.ExpectedVersion+`"` {
		return "", "", ErrUnavailable
	}
	infection, hasInfection := reply.headers["x-infection-found"]
	violations, hasViolations := reply.headers["x-violations-found"]
	if reply.status == 204 {
		if hasInfection || hasViolations || reply.headers["encapsulated"] != "" && reply.headers["encapsulated"] != "null-body=0" {
			return "", "", ErrProtocol
		}
		return "clean", "", nil
	}
	switch {
	case hasInfection:
		name := ""
		for _, part := range strings.Split(infection, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && strings.EqualFold(k, "Threat") {
				name = strings.TrimSpace(v)
			}
		}
		if !detectionPattern.MatchString(name) {
			return "", "", ErrProtocol
		}
		return "detected", name, nil
	case hasViolations:
		fields := strings.Fields(violations)
		if len(fields) < 3 {
			return "", "", ErrProtocol
		}
		if count, err := strconv.Atoi(fields[0]); err != nil || count < 1 || !detectionPattern.MatchString(fields[2]) {
			return "", "", ErrProtocol
		}
		return "detected", fields[2], nil
	default:
		// The service changed the response without naming a finding.
		return "blocked", "", nil
	}
}

// scanICAP first sends the harmless EICAR canary and requires a detection
// from the pinned ISTag: a service that answers "no content" without
// actually reaching an engine fails here instead of calling real files clean.
// Then it sends the exact accepted bytes and binds the verdict to them.
func scanICAP(ctx context.Context, d Definition, now time.Time, source io.Reader, size int64, digest string, check func() error) (*Result, error) {
	if err := validateICAP(d, now); err != nil {
		return nil, err
	}
	if size < 0 || size > d.MaxBytes || !hashPattern.MatchString(digest) {
		return nil, ErrInput
	}
	trust, err := icapTrust(ctx, d)
	if err != nil {
		return nil, err
	}
	defer trust.Close()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(d.TimeoutSeconds)*time.Second)
	defer cancel()
	if err = check(); err != nil {
		return nil, err
	}
	probe := canary()
	reply, _, _, err := icapExchange(ctx, d, trust.Bytes, bytes.NewReader(probe), int64(len(probe)), secure.Digest(probe), check)
	if err != nil {
		return nil, err
	}
	if verdict, _, err := icapVerdict(d, reply); err != nil || verdict != "detected" {
		return nil, ErrUnavailable
	}
	reply, count, sum, err := icapExchange(ctx, d, trust.Bytes, source, size, digest, check)
	if err != nil {
		return nil, err
	}
	verdict, name, err := icapVerdict(d, reply)
	if err != nil {
		return nil, err
	}
	result := &Result{Backend: ICAPBackend, Version: Version{ServiceTag: d.ExpectedVersion}, VersionSHA256: secure.Digest([]byte(d.ExpectedVersion)), ConfigurationSHA256: d.ConfigurationSHA256, Verdict: verdict, ResponseSHA256: secure.Digest(reply.raw), Bytes: count, SHA256: sum}
	if name != "" {
		result.DetectionSHA256 = secure.Digest([]byte(name))
	}
	if err = check(); err != nil {
		return nil, err
	}
	after, err := icapTrust(ctx, d)
	if err != nil {
		return nil, err
	}
	after.Close()
	return result, nil
}
